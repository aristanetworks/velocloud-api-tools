"""``VcoModel`` and ``Layered``: the base classes with the engines' operations."""

from __future__ import annotations

from typing import (
    TYPE_CHECKING,
    Final,
    Generic,
    Self,
    cast,
)

from pydantic import (
    MISSING,
    ValidationError,
)

from pyvelo.core.errors import DetachedObjectError

from .base import (
    IdentityResolver,
    JsonObject,
    VcoModelBase,
    models_inside,
    plain_json,
    raise_detached,
)
from .documents import NamedDocumentError
from .field_kind import L
from .layers import LayeredBase
from .merge import apply_patch
from .names import named_error, named_path, shown_value, vco_keys
from .patch import PatchError
from .path import Path
from .secrets import restore_secrets
from .validation import placed_lines, python_place

if TYPE_CHECKING:
    from collections.abc import (
        Mapping,
        Sequence,
    )

_INVALID_DOCUMENT: Final = (
    "this document is not a valid {model}: {lines}. No model is made of it: a "
    "value the model does not take would be kept as given, and a save would send "
    "it to the VCO. Each place is named by its attribute names, as the document "
    "has them; correct the value there and read the document again."
)
"""What refuses a named document that does not validate."""


class VcoModel(VcoModelBase):
    """A VCO model with the operations the engines give it.

    ``merge_patch`` edits it by a patch; ``named_dump``, ``named_validate``,
    ``named_place`` and ``vco_document`` write and read it as a named document.
    The modules those operations are built from work on ``VcoModelBase``.
    """

    def check_nothing_detached(self, name: str) -> None:
        """Raise ``DetachedObjectError`` naming *name* if this holds a detached model.

        This object itself is refused as ``check_not_detached`` refuses it. A
        ``VcoModel`` inside it that a write replaced (one put back as it is,
        not as a deep copy) is refused too, at the first place it sits, in
        ``mark_detached`` order: the error's ``paths`` are that place. An
        edit that reached such an object would stop half-way, with the
        changes before it applied, so an edit checks this before it changes
        anything, also when it would not reach the object.
        """
        for place, model in models_inside(self, ()):
            if not isinstance(model, VcoModelBase) or not model.is_detached:
                continue
            if not place:
                raise_detached(self, name)
            # Shown as every path is: fields by attribute, the item by its name.
            where = named_path(Path(place), self)
            raise DetachedObjectError(
                f"{type(self).__name__}.{name}: the {type(model).__name__} at "
                f"{where} is a detached object (it belongs to a module the state "
                "no longer holds) that was put back here as it is, so an edit "
                "that reached it would stop half-way, with the changes before "
                "it applied. Nothing was changed. Put a deep copy of it there "
                "instead (copy.deepcopy), take the object again from the "
                "module the state holds, or take the module's edits back with "
                'revert (pipeline.revert(state, module="<module>"))',
                [where],
            )

    def named_dump(self) -> JsonObject:
        """What a caller sees: each declared key by attribute name, every secret masked.

        ``model_dump`` is the VCO's form: its keys, with complete values. This
        is the same document as pyvelo shows it (``shown_value``): it has the
        fields ``model_dump(mode="json")`` writes at the model's level, each
        key a class declares is the attribute name, and the mask ``"***"``
        stands in place of the value of every field marked ``Secret``. The
        keys of a map, a key no class declares and all below a field that
        ``named_value`` does not read are kept as the VCO has them.

        ``named_validate`` reads the document back, edited or not, with this
        model as its ``stored``.
        """
        wire = self.model_dump(mode="json", by_alias=True)
        return cast("JsonObject", shown_value(wire, type(self)))

    @classmethod
    def vco_document(
        cls, data: Mapping[str, object], *, stored: Self | None = None
    ) -> JsonObject:
        """*data*, a document in attribute names, in the VCO's keys, its masks restored.

        The document ``named_validate`` validates: what ``model_dump`` of the
        model would be. Each attribute name is the key the VCO has for it
        (``vco_keys``, which refuses a key of the VCO's form), and each mask
        is replaced by the value *stored* holds at the same place
        (``restore_secrets``, with the wire dump of *stored*; it says what the
        same place is). A secret given in full is taken as given. A key of
        the VCO's form and a mask with no stored value at its place raise
        ``NamedDocumentError``. Nothing is validated.

        *data* is JSON: a mapping is read as an object and a tuple as a list,
        and anything else JSON does not have raises ``TypeError``, which names
        the place and quotes no value. The result is made of ``dict`` and
        ``list`` alone, shares none with *data* or with *stored*, and neither
        is changed.
        """
        kept: object = MISSING
        if stored is not None:
            kept = stored.model_dump(mode="json", by_alias=True)
        document = vco_keys(plain_json(data), cls)
        return cast("JsonObject", restore_secrets(cls, document, kept))

    @classmethod
    def named_validate(
        cls,
        data: Mapping[str, object],
        *,
        stored: Self | None = None,
        context: Mapping[str, object] | None = None,
    ) -> Self:
        """The model of *data*, a document in attribute names (``named_dump``'s form).

        ``model_validate`` of ``vco_document(data, stored=stored)``, with
        *context* as its validation context. The keys are converted and the
        masks restored before anything is validated, so what a model keeps of
        its input (the ``raw_data`` and ``raw_refs`` of a module row, which a
        save sends) is in the VCO's keys with the complete secrets, as when
        the row is validated from the VCO's own JSON.

        A row rebuilt this way, as one rebuilt from its ``model_dump``, holds
        only the keys the models declare: a save from it does not send a
        stored key the models do not know, which a save from the state as
        read does send.

        *stored* is the model *data* was dumped from: each mask in *data*
        keeps the value *stored* has at the same place. Without it a document
        that holds a mask is refused. Raises ``NamedDocumentError``: of kind
        ``vco_key`` or ``masked_secret`` as ``vco_document`` does, and of kind
        ``invalid_value`` for a document that does not validate, each place as
        *data* has it (``named_place``). No pydantic error is chained to that
        one: its ``errors()`` hold the input, which after the restore holds
        the stored secrets.
        """
        document = cls.vco_document(data, stored=stored)
        try:
            return cls.model_validate(document, context=context)
        except ValidationError as exc:
            # Where each error is and what it says; its input is left behind.
            errors = [
                (error["loc"], error["msg"]) for error in exc.errors(include_url=False)
            ]
        # The places are named and the refusal raised outside the ``except``
        # block, so the pydantic error is neither the cause nor the context of
        # this one, nor of anything ``named_place`` raises.
        lines = placed_lines((cls.named_place(loc), text) for loc, text in errors)
        message = _INVALID_DOCUMENT.format(model=cls.__name__, lines=lines)
        raise NamedDocumentError(message, Path(()), "invalid_value")

    @classmethod
    def named_place(cls, loc: Sequence[int | str]) -> Path:
        """Where a named document of this class has what validation places at *loc*.

        *loc* is the ``loc`` of one error of the ``ValidationError`` that
        ``model_validate`` raises for a document of this class: a place in the
        VCO's form. The result is the same place as ``named_dump`` writes it
        and ``named_validate`` reads it, which is how ``named_validate`` names
        each value it refuses: every field by its attribute name, an item by
        its position (``python_place``).

        A class whose named document is not its ``model_dump`` renamed field
        by field overrides this beside ``named_dump`` and ``vco_document``, so
        that the three agree: a configuration does, for the rows of its
        ``modules``.
        """
        return python_place(loc, (cls,))

    def merge_patch(
        self,
        patch: Mapping[str, object],
        *,
        resolvers: IdentityResolver | None = None,
    ) -> Self:
        """Merge *patch*, a JSON object, into this model in place; return self.

        **JSON.** *patch* is a ``dict`` (``TypeError`` otherwise) that holds what
        ``json.loads`` returns: dicts, lists, strings, finite numbers, booleans and
        ``None``, nested at most 64 levels deep (``patch.MAX_PATCH_DEPTH``). A
        selector may also be an ``int``, a ``UUID`` or the tuple of a composite
        key's parts. Anything else raises ``PatchError`` where it sits: a tuple, a
        set or a generator for a list, another mapping type for a dict, an object
        for its text, ``NaN`` or an infinity. This holds from Python too:
        ``None`` unsets a field, not ``MISSING``, and a model is given as its
        JSON-mode dump (``model_dump(mode="json")``). The patch is copied before
        it is merged (``patch.checked_patch``): the model shares no object with
        it, and a member of an ``IntEnum`` or ``StrEnum`` is copied as its plain
        ``int`` or ``str``.

        **Fields.** A key names a field by its python name, an alias or its
        camelCase form. Absent keys leave their fields as they are. For a key
        that names a field:

        - an object, on a field that holds a sub-model: merged into it, or
          built from the patch when the field is unset;
        - an object or a list, on a list field: see *Lists*;
        - an object, on a field that takes one sub-model or a list of them
          (``Model | list[Model]``): the sub-model, merged or built as
          above, unless the field holds a list, when it is item operations.
          A list value makes the field a list;
        - an object, on a map of models (``dict[K, Model]``): item
          operations by map key;
        - ``null``: unsets the field if its type includes ``MISSING``, sets
          ``None`` if it includes ``None`` and not ``MISSING``, and raises
          otherwise. The same holds in an item or sub-model the patch builds,
          except that a field whose type includes both is ``None`` there:
          leaving the key out leaves it unset, and the item's own JSON dump
          writes ``null`` for ``None``;
        - the mask ``"***"`` (``HIDDEN``), on a field marked ``Secret``: keeps
          the stored value, as it does in a named document. The field is left
          as it is and nothing is planned for it. Where nothing is stored to
          keep (the field is unset, or the patch builds the model: an
          ``add``, an item of a list value that pairs with no stored item, a
          sub-model that was unset) it
          raises ``PatchError`` of kind ``masked_secret``, since the mask
          would be written to the VCO as the secret: give the secret in
          full, or leave the key out;
        - anything else: replaces the value.

        **Equal values.** A value equal to what the field holds is no change,
        in a model the patch does not build: the field is left as it was, not
        marked set, and turns on no override flag. Equal is as a save
        compares values (``same_held``), once the value is merged, so a part
        of an object given equal to what it holds is no change either. So a
        document this model gave (``model_dump(mode="json")``,
        ``named_dump()``) given back plans nothing, though it holds the
        model's default for each key the data as read lacks. A value that
        differs is merged as below and above.

        **Inheritable fields.** On an edge layer (``Data[Edge]``) an
        ``Inheritable`` field holds an ``Owned``, and a patch changes who owns
        the value:

        - ``null``: inherits (``Owned.inherit``), whatever the inner type
          takes; the edge stores nothing, or the reset object of a ``ByFlag``
          field that declares one. It is no change where the edge stores
          ``null`` (as a dump gives it back) or what inheriting stores;
        - a value that is not an object: sets the value local
          (``Owned.set_local``), validated as above;
        - an object, on a field that is local: merged into the local value;
        - a value equal to the one a field that is not local runs with: no
          change, and the field stays inherited (see *Equal values*; the
          ``ServerOwned`` fields, which the edge's copy does not hold, are
          not compared). An empty object gives no value and is not one;
        - an object, on a field that is not local: ``Owned.localize`` makes
          the value the edge's own first, and the object is merged into it.
          That is a copy of the profile's value, or of the field's display
          default where the profile stores none, with no ``ServerOwned``
          field once merged, whatever the object gives; or, on a ``presence_wins``
          field where the edge stores an object with its flag off, that
          object, kept (nothing is copied). ``UnboundError`` on a model
          that was not read from a loaded state, which does not know its
          profile, when a copy is needed;
        - a member of a coupled group: ``null`` inherits the whole group,
          and any other value first makes the group local (``localize``:
          each member that is not local, copied from the profile), then
          applies as above to that member. A member that gets ``null`` from
          the profile and from its default raises ``GroupOwnershipError``
          unless the same patch gives it a value, and the anchor raises all
          the same;
        - the flag of a ``ByFlag`` field (``override``) is not patchable: it
          follows the value, set when an object is given, and ``null``
          inherits. A flag key equal to the stored object's flag is no change.

        The profile layer (``Data[Profile]``) holds a plain value: the rows
        above this one apply, with ``null`` as its inner type takes it. A
        patch that gives it a value, in place or not, marks it stored, so a
        value equal to the display default is written all the same where the
        profile stores none.

        Every value assigned is first validated as pydantic validates the
        field when it parses a response: the same coercions and constraints,
        the field's validators and the model's config. The one difference: a
        field that tolerates a bad value from the VCO (``DefaultingScalar``,
        ``DefaultingModel``, ``Lenient``, ``NoneIsFalse`` and its siblings)
        does not in a patch, so the bad value raises. A boolean is taken only
        where the field holds one: ``true`` for a number raises. After the
        merge, every model the patch changed is checked as the parser would
        check it: its ``after`` and ``wrap`` model validators
        (``@model_validator``; a ``before`` one takes raw input, not a model)
        run, and where it sits in a union of several models (a field, or the
        items of a list) it must still be the member its fields select. A
        change that fails raises ``PatchError`` at the model's path: a patch
        that deletes every netflow collector while ``enabled`` stays true
        raises at the netflow block, so set ``enabled`` in the same patch. The
        check runs on a copy: a validator that rewrites values does not change
        what the patch wrote. An item or sub-model built whole from the patch is
        validated whole, its model validators included. A key that names no
        field raises, at every depth, items and sub-models built from the
        patch included, and so do two keys that name one field (``rule_id``
        and ``ruleId``). Keys that start with ``_`` are directives: only
        ``_op`` and ``_position``, and only on a list item's value.
        ``OverrideFlag`` fields are set to True when a sibling that is not
        ``EdgeLocal`` changes. On an edge layer the layer's own section then
        applies in place of the profile's, with nothing copied from the
        profile. A ``Resolvable`` field given a name resolves it to an ID with
        *resolvers*.

        **Lists.** Each list field has a kind (``list_kind``):

        - keyed (``KeyField``): items are named by key, alt key, label or
          position;
        - value (``list[str]`` or ``list[int]`` without ``Positional()``): by
          the value or a position;
        - positional (``Positional()``, or a list of models that declares
          nothing, which ``list_kind`` reports as ``"undeclared"``): by
          position;
        - untyped (``list[Any]``, ``list[dict]``): not at all; it takes a
          list value only;
        - map (``dict[K, Model]``): by map key. It takes an object only and
          has no order: no positions, no ``move`` and no ``_position``. An
          ``add`` validates its key as the map's key type and keeps that type
          (``"2"`` adds the key ``2`` of a ``dict[int, ...]``). A ``dict`` of
          anything else is a plain value.

        A list value for a keyed or positional list of models, its items
        objects, is paired with the list item by item. In a keyed list an
        item that gives an alt key pairs with the item that has it, and any
        other item with an item of its key (the n-th of a key with the n-th);
        in a positional list item *i* pairs with item *i*. A paired item is a
        change of that item, so a field it leaves out keeps its value. An
        item that pairs with none is built as an ``add`` builds one, and an
        item that none pairs with is deleted; the list is then in the order
        of the value. An item the value adds must not repeat the key of
        another of its items, and no two items may give one alt key. In a
        list keyed by a ``NameOf`` field an item takes the resolver's name,
        and an added one takes its IDs: one that gets them from neither a
        resolver nor its own fields raises ``LookupError``. Any other list
        value replaces the list, its items validated. An object is item
        operations, keyed by selector.

        **Selectors.** In a keyed list, tried in this order:

        1. the key, compared in string form (``"10"`` names VLAN 10). For a
           composite key (``KeyField`` with several fields): its parts joined by
           commas (``10.0.0.0,24,192.168.1.1,GE3``), the parts compared in
           string form; a part that holds a comma or a quote needs the form
           ``key_text`` writes (``"a,b",24,...``), which is tried first;
           in Python also a tuple of the parts;
        2. ``at(n)``, which is ``"#n"``: the item at position ``n``, counted
           from 0 in the list as it was before the patch (any kind of list);
        3. ``"+"`` or ``"+tag"``: a new item, for ``add`` only; the tag only
           keeps two such selectors apart;
        4. the alt key (``KeyField(alt=...)``), in string form;
        5. the label (``KeyField(label=...)``);
        6. where the key is a ``NameOf`` field and *resolvers* are given, the
           name the resolver has for the selector (matched ignoring case),
           as the key again. A name it does not know raises
           ``ResolutionError``.

        In a value list: the value, then ``"#n"``. In a positional list only
        ``"#n"`` names an item, and ``"+"`` adds one. A selector that names no
        item, or several, raises; for several, the message lists each match
        with its position and key. Two selectors that name one item raise. An
        item whose key, or a part of it, is null or absent has no key.

        **Item operations.** The value under a selector:

        - a plain object: a change, merged into the item. It may change the
          key (a rename) to one no other item has. It may change the alt key
          to one no other item has. A list of values takes none. An empty
          object changes nothing; it must still name one item.
        - ``add(body, **place)``, which is ``{"_op": "add", ...}``: a new
          item built from *body*, validated whole. In a keyed list the
          selector is the key and is written into the item; a body that gives
          another key raises, and so does a key that is already in the list,
          as a key or as another item's alt key. A body that gives an alt
          key another item has raises too. Under ``"+"`` the key is whatever
          the body gives; in a list keyed by a ``NameOf`` field a name in the
          body is an ``add`` under that name. In a value list the selector
          is the value and ``add`` takes no body; in a map it is the new key.
          Neither takes ``"+"``, and a map takes no ``"#n"``. A positional
          list of models takes ``add`` under ``"+"`` only, one of values none
          (give a list value), and ``at(n)`` never takes one. An item an
          ``add`` builds is a new item: deleting a rule and then adding one
          under the same name plans a removal and an addition, and nothing of
          the old rule is kept, neither its logical ID (the VCO issues a new
          one for a firewall rule) nor keys of it that pyvelo does not model.
          To change a rule and keep it the same rule, change it:
          ``{"a": {...}}``. One patch cannot delete an item and add one under
          its key; send the delete, then the add.
        - ``delete()``, which is ``{"_op": "delete"}``: the item is removed.
          It carries nothing else.
        - ``move(**place)``, which is ``{"_position": P}``: the item moves.

        ``null`` (write ``delete()``), a scalar or a list raises. ``P`` is
        ``"first"``, ``"last"``, ``{"before": S}`` or ``{"after": S}``, ``S`` a
        selector of another item of the list (a composite key also as a JSON
        array of its parts); *place* is one of ``first=True``, ``last=True``,
        ``before=S``, ``after=S``. A ``_position`` may go with a change or an
        ``add``; an ``add`` without one goes last. An anchor that names no
        item, several, the item itself or an item the patch deletes raises.
        Every selector and anchor is resolved against the list as it was;
        then come changes, then deletes, then adds and moves in the order
        written (in a map: changes, deletes, adds). In an item or sub-model
        the patch builds, a field that takes only a list takes a list value
        or an object of ``add`` entries only.

        **Errors.** A patch that cannot be applied raises ``PatchError`` (a
        ``ValueError``) whose ``path`` is where in the patch it failed, with
        each item self has named as pyvelo shows it whatever selector the
        patch used (``names.named_error``: ``rules[#0].bogus`` is
        ``rules[Web].bogus`` where the first rule is ``Web``; an item of a
        list value keeps its part, and so does the selector a ``duplicate``
        gives a second time), and whose ``kind`` says which sort of refusal
        it is (``patch.PatchErrorKind``); a pydantic
        ``ValidationError`` behind it is its ``__cause__``. Resolver errors
        keep their types. A name on a field whose resolver is not registered
        raises ``PatchError`` at the field, unless the text can be the ID.
        All or nothing: a patch that raises, ``PatchError``,
        ``ResolutionError`` or ``LookupError``, leaves self as it was, the
        same dump and the same ``model_fields_set``. On an object a write
        replaced (``is_detached``: a save or ``update_module`` did it) it
        raises ``DetachedObjectError`` before anything else, and so it does on
        a model that holds such an object anywhere inside (one put back as it
        is, not as a deep copy), naming where it sits, also for a patch that
        would not reach it (``check_nothing_detached``).
        """
        self.check_nothing_detached("merge_patch")

        try:
            _ = apply_patch(self, patch, resolvers)
        except PatchError as error:
            # Self is as it was, so the selectors the patch wrote name its items.
            named = named_error(error, self, resolvers, patch=patch)
            # The frames below this one: the raise adds this one again.
            below = None if error.__traceback__ is None else error.__traceback__.tb_next
        else:
            return self
        # Raised outside the handler: the error is one, with the cause and the
        # frames of the error it names, and nothing else as its context. The
        # locals go, so this frame, which the traceback holds, holds no error.
        try:
            raise named.with_traceback(below)
        finally:
            del named, below


class Layered(VcoModel, LayeredBase[L], Generic[L]):  # noqa: UP046 (one shared constrained L, as a TypeVar)
    """Base of the models whose fields depend on the layer, as a ``VcoModel``."""
