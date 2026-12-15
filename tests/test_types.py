import logging
from pathlib import Path

import ida_auto
import ida_ida
import ida_typeinf
import idc
import pytest
from conftest import max_ida_version, min_ida_version
from ida_idaapi import BADADDR

import ida_domain  # isort: skip
from ida_domain.base import DatabaseError, InvalidEAError, InvalidParameterError
from ida_domain.types import (
    CallingConvention,
    ObjectIOFlags,
    TypeAttr,
    TypeDetails,
    TypeDetailsVisitor,
    TypeKind,
    UdtAttr,
)
from ida_domain.xrefs import XrefType

logger = logging.getLogger(__name__)


def test_types(test_env):
    db = test_env
    all_types = db.types
    assert len(list(all_types)) == 0

    til_path = Path(__file__).parent / 'resources' / 'example.til'
    assert til_path.exists()
    til = db.types.load_library(til_path)
    assert til

    types_list = list(db.types.get_all(library=til, type_kind=TypeKind.NUMBERED))
    assert len(types_list) == 3

    types_list = list(db.types.get_all(library=til))
    assert len(types_list) == 3

    assert db.types.import_type(til, 'STRUCT_EXAMPLE')
    assert len(list(db.types)) == 2

    tif = db.types.get_by_name('STRUCT_EXAMPLE')
    assert not db.types.apply_at(tif, 0xB3)

    type_info = db.types.get_at(0xB3)
    assert type_info is None

    assert db.types.apply_at(tif, 0x330)
    type_info = db.types.get_at(0x330)
    assert type_info
    assert type_info.get_tid() == tif.get_tid()

    # Print details via visitor
    visitor = TypeDetailsVisitor(db)
    assert db.types.traverse(tif, visitor)
    for item in visitor.output:
        logger.debug(vars(item))
        if item.udt:
            logger.debug(vars(item.udt))

    # Check for missing attr handlers
    for i in TypeAttr:
        assert i in TypeDetails._HANDLERS

    for k, _ in TypeDetails._HANDLERS.items():
        assert k in TypeAttr

    # Check details
    type_details: TypeDetails = db.types.get_details(tif)
    assert type_details
    assert type_details.name == 'STRUCT_EXAMPLE'
    assert type_details.udt
    assert type_details.udt.num_members == 3
    assert not type_details.array
    assert not type_details.ptr
    assert not type_details.enum
    assert not type_details.bitfield
    assert not type_details.func

    # Check attributes
    attrs = type_details.attributes
    assert attrs
    assert TypeAttr.ATTACHED in attrs
    assert TypeAttr.UDT in attrs
    assert TypeAttr.COMPLEX in attrs
    assert TypeAttr.DECL_TYPEDEF in attrs
    assert TypeAttr.STRUCT in attrs
    assert TypeAttr.WELL_DEFINED in attrs
    assert not TypeAttr.ARRAY in attrs
    assert not TypeAttr.PTR in attrs

    # Test type comment methods
    test_comment = 'Test type comment'

    # Test setting comment for the STRUCT_EXAMPLE type
    assert db.types.set_comment(tif, test_comment)
    retrieved_comment = db.types.get_comment(tif)
    assert retrieved_comment == test_comment

    # Test getting non-existent comment returns empty string
    # Create a simple type without comment
    simple_type = ida_typeinf.tinfo_t()
    empty_comment = db.types.get_comment(simple_type)
    assert empty_comment == ''

    db.types.unload_library(til)

    errors = db.types.parse_declarations(None, 'enum eMyType { first, second };', 0)
    assert errors == 0

    tif = db.types.get_by_name('eMyType')
    assert tif is not None

    details = db.types.get_details(tif)
    assert (
        details.attributes
        | TypeAttr.ATTACHED
        | TypeAttr.COMPLEX
        | TypeAttr.CORRECT
        | TypeAttr.DECL_COMPLEX
        | TypeAttr.DECL_TYPEDEF
        | TypeAttr.ENUM
        | TypeAttr.SUE
        | TypeAttr.UDT
        | TypeAttr.WELL_DEFINED
        | TypeAttr.EXT_ARITHMETIC
        | TypeAttr.EXT_INTEGRAL
    )

    assert details.size == 4

    tif = db.types.parse_one_declaration(None, 'struct {int x; int y;};', 'Point22')
    assert tif.get_type_name() == 'Point22'
    tif = db.types.get_by_name('Point22')
    assert tif is not None
    assert tif.get_type_name() == 'Point22'

    tif = db.types.parse_one_declaration(
        None,
        'struct Point22 {int x; int y;}; union UserData { int buffer[10]; Point22 point; };',
        'Union1996',
    )
    assert tif is not None
    assert tif.get_type_name() == 'Union1996'

    with pytest.raises(InvalidParameterError):
        tif = db.types.parse_one_declaration(None, 'struct {int x; int y;};', '')
    # name=None is the transient mode — parses but does not register
    tif = db.types.parse_one_declaration(None, 'struct {int x; int y;};', None)
    assert tif is not None
    assert not tif.empty()
    with pytest.raises(InvalidParameterError):
        tif = db.types.parse_one_declaration(None, '', 'Dummy')
    with pytest.raises(InvalidParameterError):
        tif = db.types.parse_one_declaration(None, 'struct', 'Dummy')
    with pytest.raises(InvalidEAError):
        db.types.get_at(0xFFFFFFFF)
    with pytest.raises(InvalidEAError):
        db.types.apply_at(tif, 0xFFFFFFFF)

    types_list = list(db.types.get_all(library=None, type_kind=TypeKind.NUMBERED))
    assert len(types_list) == 5

    errors = db.types.parse_declarations(
        None, 'struct { int first; int second; } anon_instance;', 0
    )
    assert errors == 0

    types_list = list(db.types.get_all(library=None, type_kind=TypeKind.NUMBERED))
    assert len(types_list) == 6


def test_type_xrefs(tiny_struct_env):
    db = tiny_struct_env

    decls = """
    enum PacketStatus { STATUS_READY = 42, STATUS_ERROR = 99 };
    struct Packet { char *text; unsigned int length; enum PacketStatus status; };
    """
    assert db.types.parse_declarations(None, decls, 0) == 0
    packet = db.types.get_by_name('Packet')
    status_enum = db.types.get_by_name('PacketStatus')
    assert packet is not None
    assert status_enum is not None

    g_packet = idc.get_name_ea_simple('g_packet')
    assert g_packet != BADADDR
    assert db.types.apply_at(packet, g_packet)
    assert ida_auto.auto_wait()

    def xref_pairs(xrefs):
        return {(xref.from_ea, xref.type) for xref in xrefs}

    assert xref_pairs(db.types.get_xrefs_to(packet)) == {(g_packet, XrefType.READ)}

    assert xref_pairs(db.types.get_member_xrefs_to(packet, 'text')) == {(0x04, XrefType.WRITE)}
    length_xrefs = xref_pairs(db.types.get_member_xrefs_to(packet, 'length'))
    assert length_xrefs == {(0x0F, XrefType.WRITE), (0x2A, XrefType.READ)}
    assert xref_pairs(db.types.get_member_xrefs_to(packet, 1)) == length_xrefs

    # Add the Packet.status annotation that cannot be inferred through Packet*.
    assert idc.op_stroff(0x44, 0, packet.get_tid(), 0)
    ida_auto.plan_ea(0x44)
    assert ida_auto.auto_wait()

    assert xref_pairs(db.types.get_member_xrefs_to(packet, 'status')) == {
        (0x19, XrefType.WRITE),
        (0x44, XrefType.WRITE),
    }

    # Mark the immediate assigned to Packet.status as STATUS_READY.
    assert idc.op_enum(0x19, 1, status_enum.get_tid(), 0)
    ida_auto.plan_ea(0x19)
    assert ida_auto.auto_wait()

    assert xref_pairs(db.types.get_member_xrefs_to(status_enum, 'STATUS_READY')) == {
        (0x19, XrefType.SYMBOLIC)
    }
    assert xref_pairs(db.types.get_member_xrefs_to(status_enum, 'STATUS_ERROR')) == {
        (g_packet, XrefType.SYMBOLIC)
    }

    assert {x.from_ea for x in db.types.get_xrefs_to(packet, include_members=True)} == {
        g_packet,
        0x04,
        0x0F,
        0x19,
        0x2A,
        0x44,
    }

    # Packet.status depends on the named PacketStatus type.
    from_xrefs = list(db.types.get_xrefs_from(packet, include_members=True))
    assert len(from_xrefs) == 1
    source = db.types.resolve_tid(from_xrefs[0].from_ea)
    assert source is not None
    assert source.member is not None
    assert source.member.name == 'status'
    dependency = db.types.resolve_tid(from_xrefs[0].to_ea)
    assert dependency is not None
    assert dependency.member is None
    assert dependency.type.get_type_name() == 'PacketStatus'
    assert list(db.types.get_member_xrefs_from(packet, 'status')) == from_xrefs

    # Resolve a member TID obtained through the generic xref API.
    member_ref = next(x for x in db.xrefs.from_ea(0x2A) if db.is_private_ea(x.to_ea))
    resolved = db.types.resolve_tid(member_ref.to_ea)
    assert resolved is not None
    assert resolved.type.get_type_name() == 'Packet'
    assert resolved.member is not None
    assert resolved.member.name == 'length'
    assert resolved.member.offset == 8

    resolutions = set()
    for xref in db.xrefs.from_ea(0x19):
        if db.is_private_ea(xref.to_ea):
            resolved = db.types.resolve_tid(xref.to_ea)
            resolutions.add((resolved.type.get_type_name(), resolved.member.name))
    assert resolutions == {('Packet', 'status'), ('PacketStatus', 'STATUS_READY')}

    # Function addresses resolve to their frame type.
    resolved = db.types.resolve_tid(0x04)
    assert resolved is not None
    assert resolved.member is None
    assert resolved.type.is_udt()

    assert db.types.resolve_tid(0x54) is None

    with pytest.raises(InvalidParameterError):
        db.types.get_xrefs_to(db.types.create_primitive(4))  # transient type, no tid
    with pytest.raises(InvalidParameterError):
        db.types.get_member_xrefs_to(packet, 'no_such_member')
    with pytest.raises(InvalidParameterError):
        db.types.get_member_xrefs_to(packet, 3)  # index out of range
    with pytest.raises(InvalidParameterError):
        db.types.get_member_xrefs_to(db.types.create_primitive(4), 0)  # not a udt/enum

    transient = (
        db.types.create_struct('Transient').add_member('x', db.types.create_primitive(4)).build()
    )
    with pytest.raises(InvalidParameterError):
        db.types.get_member_xrefs_to(transient, 'x')


# =============================================================================
# Object Serialization / Deserialization Tests
# =============================================================================


def test_serialize_object_to_bytes_and_retrieve(test_env):
    """
    Test storing an object to bytes and retrieving it back.
    This tests the round-trip serialization without database involvement.
    """
    db = test_env

    # Create a simple struct type: struct Point { int x; int y; };
    point_type = (
        db.types.create_struct('TestPoint')
        .add_member('x', db.types.create_primitive(4))
        .add_member('y', db.types.create_primitive(4))
        .build()
    )

    # Create test data
    test_data = {'x': 42, 'y': 100}

    # Serialize to bytes
    packed = db.types.serialize_object_to_bytes(point_type, test_data)
    assert packed is not None
    assert len(packed) == 8  # Two 4-byte integers

    # Parse from bytes
    retrieved = db.types.parse_object_from_bytes(point_type, packed)
    assert retrieved is not None
    assert retrieved['x'] == 42
    assert retrieved['y'] == 100


def test_store_object_at_and_retrieve(test_env):
    """
    Test storing an object to a database address and retrieving it back.
    This tests the full database integration.
    """
    db = test_env

    # Create a simple struct type
    point_type = (
        db.types.create_struct('TestPoint2')
        .add_member('x', db.types.create_primitive(4))
        .add_member('y', db.types.create_primitive(4))
        .build()
    )

    # Use an address in the .data segment (starts at 0x330)
    test_ea = 0x330

    # Create test data
    test_data = {'x': 123, 'y': 456}

    # Store to database
    db.types.store_object_at(test_ea, point_type, test_data)

    # Retrieve from database
    retrieved = db.types.parse_object_at(test_ea, point_type)
    assert retrieved is not None
    assert retrieved['x'] == 123
    assert retrieved['y'] == 456


def test_retrieve_object_invalid_ea(test_env):
    """Test that parse_object_at raises InvalidEAError for invalid addresses."""
    db = test_env
    from ida_domain.base import InvalidEAError

    point_type = (
        db.types.create_struct('TestPoint3').add_member('x', db.types.create_primitive(4)).build()
    )

    with pytest.raises(InvalidEAError):
        db.types.parse_object_at(BADADDR, point_type)


def test_serialize_object_to_bytes_invalid_parameter(test_env):
    """Test that serialize_object_to_bytes raises InvalidParameterError for invalid input."""
    db = test_env

    point_type = (
        db.types.create_struct('TestPoint4').add_member('x', db.types.create_primitive(4)).build()
    )

    with pytest.raises(InvalidParameterError):
        db.types.serialize_object_to_bytes(point_type, 'not a dict')  # type: ignore


def test_parse_object_from_bytes_invalid_data(test_env):
    """Test that parse_object_from_bytes raises InvalidParameterError for invalid data."""
    db = test_env

    point_type = (
        db.types.create_struct('TestPoint5').add_member('x', db.types.create_primitive(4)).build()
    )

    with pytest.raises(InvalidParameterError):
        db.types.parse_object_from_bytes(point_type, b'')  # Empty bytes


def test_apply_declaration_at(test_env):
    """Test applying a C declaration to an address."""
    db = test_env

    # Apply a function type declaration to the entry point
    entry = db.entries[0]
    result = db.types.apply_declaration_at(entry.address, 'int sub(int x);')
    assert result is True

    # Verify the type was applied
    applied = db.types.get_at(entry.address)
    assert applied is not None


def test_apply_declaration_at_invalid_ea(test_env):
    """Test that apply_declaration_at raises InvalidEAError for invalid addresses."""
    db = test_env
    from ida_domain.base import InvalidEAError

    with pytest.raises(InvalidEAError):
        db.types.apply_declaration_at(BADADDR, 'int foo(void)')


def test_apply_declaration_at_empty_decl(test_env):
    """Test that apply_declaration_at raises InvalidParameterError for empty declaration."""
    db = test_env

    entry = db.entries[0]
    with pytest.raises(InvalidParameterError):
        db.types.apply_declaration_at(entry.address, '')


def test_apply_declaration_at_invalid_decl(test_env):
    """Test that apply_declaration_at raises InvalidParameterError for unparseable declaration."""
    db = test_env

    entry = db.entries[0]
    with pytest.raises(InvalidParameterError):
        db.types.apply_declaration_at(entry.address, 'not a valid declaration !!!')


def test_parse_one_declaration_primitive_type(test_env):
    """parse_one_declaration accepts bare type expressions, with or
    without the trailing ``;`` (the wrapper normalizes).  Also works in
    transient mode (no ``name``) — no til entry is created."""
    db = test_env
    for i, decl in enumerate(['int;', 'int', 'unsigned short', 'char *', 'unsigned char[16]']):
        # transient mode
        tif = db.types.parse_one_declaration(None, decl)
        assert tif is not None
        assert not tif.empty()
        # named mode still works
        tif = db.types.parse_one_declaration(None, decl, f'_probe_{i}')
        assert tif is not None
        assert not tif.empty()


def test_apply_declaration_at_primitive_type(test_env):
    """apply_declaration_at must not reject bare type expressions at the
    parse stage, with or without the trailing ``;``."""
    db = test_env
    entry = db.entries[0]
    for decl in ['int;', 'int']:
        try:
            db.types.apply_declaration_at(entry.address, decl)
        except InvalidParameterError as e:
            pytest.fail(f'apply_declaration_at rejected {decl!r} at parse: {e}')


def test_store_object_at_invalid_ea(test_env):
    """Test that store_object_at raises InvalidEAError for invalid addresses."""
    db = test_env
    from ida_domain.base import InvalidEAError

    point_type = (
        db.types.create_struct('TestPoint6').add_member('x', db.types.create_primitive(4)).build()
    )

    with pytest.raises(InvalidEAError):
        db.types.store_object_at(BADADDR, point_type, {'x': 1})


def test_nested_structure_store_and_parse_at(test_env):
    """Test store/parse round-trip with nested structures at a database address."""
    db = test_env
    from ida_idaapi import object_t

    inner_type = (
        db.types.create_struct('InnerNested')
        .add_member('a', db.types.create_primitive(4))
        .add_member('b', db.types.create_primitive(4))
        .build()
    )
    outer_type = (
        db.types.create_struct('OuterNested')
        .add_member('x', db.types.create_primitive(4))
        .add_member('nested', inner_type)
        .add_member('y', db.types.create_primitive(4))
        .build()
    )

    test_ea = 0x330
    test_data = {'x': 1, 'nested': {'a': 2, 'b': 3}, 'y': 4}
    db.types.store_object_at(test_ea, outer_type, test_data)

    retrieved = db.types.parse_object_at(test_ea, outer_type)
    assert isinstance(retrieved, object_t)
    assert retrieved['x'] == 1
    assert retrieved['y'] == 4
    # Nested struct is an object_t, accessible by attribute or key
    assert isinstance(retrieved.nested, object_t)
    assert retrieved['nested']['a'] == 2
    assert retrieved.nested.b == 3


def test_nested_structure_serialize_and_parse_bytes(test_env):
    """Test serialize/parse round-trip with nested structures via bytes."""
    db = test_env
    from ida_idaapi import object_t

    inner_type = (
        db.types.create_struct('InnerBytes')
        .add_member('a', db.types.create_primitive(4))
        .add_member('b', db.types.create_primitive(4))
        .build()
    )
    outer_type = (
        db.types.create_struct('OuterBytes')
        .add_member('x', db.types.create_primitive(4))
        .add_member('nested', inner_type)
        .add_member('y', db.types.create_primitive(4))
        .build()
    )

    test_data = {'x': 10, 'nested': {'a': 20, 'b': 30}, 'y': 40}
    packed = db.types.serialize_object_to_bytes(outer_type, test_data)
    assert len(packed) == 16  # 4 ints * 4 bytes

    retrieved = db.types.parse_object_from_bytes(outer_type, packed)
    assert isinstance(retrieved, object_t)
    assert retrieved.x == 10
    assert isinstance(retrieved.nested, object_t)
    assert retrieved.nested.a == 20
    assert retrieved.nested.b == 30
    assert retrieved.y == 40


def test_struct_with_array_member_round_trip(test_env):
    """Test serialize/parse round-trip for a struct containing an array member."""
    db = test_env
    from ida_idaapi import object_t

    arr_type = db.types.create_array(db.types.create_primitive(4), 3)
    struct_type = (
        db.types.create_struct('WithArray')
        .add_member('id', db.types.create_primitive(4))
        .add_member('values', arr_type)
        .build()
    )

    test_data = {'id': 99, 'values': [10, 20, 30]}
    packed = db.types.serialize_object_to_bytes(struct_type, test_data)
    assert len(packed) == 16  # 4 ints * 4 bytes

    retrieved = db.types.parse_object_from_bytes(struct_type, packed)
    assert isinstance(retrieved, object_t)
    assert retrieved.id == 99
    # Array members are returned as object_t with string-index keys
    assert isinstance(retrieved.values, object_t)
    assert retrieved.values['0'] == 10
    assert retrieved.values['1'] == 20
    assert retrieved.values['2'] == 30


def test_struct_with_array_member_store_and_parse_at(test_env):
    """Test store/parse at address for a struct containing an array member."""
    db = test_env
    from ida_idaapi import object_t

    arr_type = db.types.create_array(db.types.create_primitive(4), 3)
    struct_type = (
        db.types.create_struct('WithArray2')
        .add_member('id', db.types.create_primitive(4))
        .add_member('values', arr_type)
        .build()
    )

    test_ea = 0x330
    test_data = {'id': 42, 'values': [1, 2, 3]}
    db.types.store_object_at(test_ea, struct_type, test_data)

    retrieved = db.types.parse_object_at(test_ea, struct_type)
    assert isinstance(retrieved, object_t)
    assert retrieved.id == 42
    assert isinstance(retrieved.values, object_t)
    assert retrieved.values['0'] == 1
    assert retrieved.values['1'] == 2
    assert retrieved.values['2'] == 3


def test_serialize_primitive_type_rejected(test_env):
    """Test that serializing a primitive type (not a struct/union) raises InvalidParameterError."""
    db = test_env

    dword_type = db.types.create_primitive(4)
    # Pass a dict so the obj check doesn't short-circuit before the UDT check.
    with pytest.raises(InvalidParameterError):
        db.types.serialize_object_to_bytes(dword_type, {})


def test_store_primitive_type_rejected(test_env):
    """Test that storing a primitive type (not a struct/union) raises InvalidParameterError."""
    db = test_env

    dword_type = db.types.create_primitive(4)
    # Pass a dict so the obj check doesn't short-circuit before the UDT check.
    with pytest.raises(InvalidParameterError):
        db.types.store_object_at(0x330, dword_type, {})


def test_union_serialize_and_parse_bytes(test_env):
    """Test serialize/parse round-trip for a union — signed vs unsigned reinterpretation."""
    db = test_env
    from ida_idaapi import object_t

    union_type = (
        db.types.create_union('TestUnion')
        .add_member('as_signed', db.types.create_primitive(4, signed=True))
        .add_member('as_unsigned', db.types.create_primitive(4, signed=False))
        .add_member('as_short', db.types.create_primitive(2, signed=True))
        .build()
    )
    assert union_type.is_union()

    packed = db.types.serialize_object_to_bytes(union_type, {'as_signed': -1})
    retrieved = db.types.parse_object_from_bytes(union_type, packed)
    assert isinstance(retrieved, object_t)
    assert retrieved.as_signed == -1
    assert retrieved.as_unsigned == 0xFFFFFFFF
    assert retrieved.as_short == -1  # low 2 bytes of 0xFFFFFFFF

    # Store a value where the short member differs from the int members
    packed2 = db.types.serialize_object_to_bytes(union_type, {'as_unsigned': 0x00010002})
    retrieved2 = db.types.parse_object_from_bytes(union_type, packed2)
    assert retrieved2.as_signed == 0x00010002
    assert retrieved2.as_unsigned == 0x00010002
    assert retrieved2.as_short == 2  # low 2 bytes only


def test_union_store_and_parse_at(test_env):
    """Test store/parse round-trip for a union at a database address."""
    db = test_env
    from ida_idaapi import object_t

    union_type = (
        db.types.create_union('TestUnion2')
        .add_member('as_signed', db.types.create_primitive(4, signed=True))
        .add_member('as_unsigned', db.types.create_primitive(4, signed=False))
        .add_member('as_short', db.types.create_primitive(2, signed=True))
        .build()
    )

    test_ea = 0x330
    db.types.store_object_at(test_ea, union_type, {'as_unsigned': 0x00010002})
    retrieved = db.types.parse_object_at(test_ea, union_type)
    assert isinstance(retrieved, object_t)
    assert retrieved.as_signed == 0x00010002
    assert retrieved.as_unsigned == 0x00010002
    assert retrieved.as_short == 2


def test_struct_with_union_member_round_trip(test_env):
    """Test serialize/parse round-trip for a struct containing a union member."""
    db = test_env
    from ida_idaapi import object_t

    union_type = (
        db.types.create_union('InnerUnion')
        .add_member('as_signed', db.types.create_primitive(4, signed=True))
        .add_member('as_unsigned', db.types.create_primitive(4, signed=False))
        .add_member('as_short', db.types.create_primitive(2, signed=True))
        .build()
    )
    struct_type = (
        db.types.create_struct('HasUnion')
        .add_member('tag', db.types.create_primitive(4))
        .add_member('data', union_type)
        .build()
    )

    test_data = {'tag': 1, 'data': {'as_unsigned': 0x0003FFFF}}
    packed = db.types.serialize_object_to_bytes(struct_type, test_data)
    retrieved = db.types.parse_object_from_bytes(struct_type, packed)

    assert isinstance(retrieved, object_t)
    assert retrieved.tag == 1
    assert isinstance(retrieved.data, object_t)
    assert retrieved.data.as_signed == 0x0003FFFF
    assert retrieved.data.as_unsigned == 0x0003FFFF
    assert retrieved.data.as_short == -1  # low 2 bytes = 0xFFFF


def test_struct_builder_build_and_save_replace(test_env):
    """Test that build_and_save replaces an existing type only with replace=True."""
    db = test_env
    int4 = db.types.create_primitive(4)

    db.types.create_struct('Replaced').add_member('a', int4).build_and_save()
    assert db.types.parse_declarations(None, 'struct ReplacedHolder { Replaced inner; };', 0) == 0
    ordinal = db.types.get_by_name('Replaced').get_ordinal()

    two_members = db.types.create_struct('Replaced').add_member('a', int4).add_member('b', int4)
    with pytest.raises(DatabaseError):
        two_members.build_and_save()
    assert db.types.get_by_name('Replaced').get_size() == 4

    replaced = two_members.build_and_save(replace=True)
    assert replaced.get_ordinal() == ordinal
    assert replaced.get_size() == 8
    assert db.types.get_by_name('ReplacedHolder').get_size() == 8

    db.types.create_struct('ReplacedNew').add_member('a', int4).build_and_save(replace=True)
    assert db.types.get_by_name('ReplacedNew').get_size() == 4


def test_union_builder_build_and_save_replace(test_env):
    """Test that build_and_save replaces an existing union only with replace=True."""
    db = test_env
    int4, int8 = db.types.create_primitive(4), db.types.create_primitive(8)

    db.types.create_union('ReplacedUnion').add_member('a', int4).build_and_save()
    ordinal = db.types.get_by_name('ReplacedUnion').get_ordinal()

    wider = db.types.create_union('ReplacedUnion').add_member('a', int4).add_member('b', int8)
    with pytest.raises(DatabaseError):
        wider.build_and_save()
    assert db.types.get_by_name('ReplacedUnion').get_size() == 4

    replaced = wider.build_and_save(replace=True)
    assert replaced.get_ordinal() == ordinal
    assert replaced.get_size() == 8


def test_enum_builder_build_and_save_replace(test_env):
    """Test that build_and_save replaces an existing enum only with replace=True."""
    db = test_env

    db.types.create_enum('ReplacedEnum').add_member('A', 1).build_and_save()
    ordinal = db.types.get_by_name('ReplacedEnum').get_ordinal()

    more = db.types.create_enum('ReplacedEnum').add_member('A', 1).add_member('B', 2)
    with pytest.raises(DatabaseError):
        more.build_and_save()
    assert db.types.get_enum_member_count(db.types.get_by_name('ReplacedEnum')) == 1

    replaced = more.build_and_save(replace=True)
    assert replaced.get_ordinal() == ordinal
    assert db.types.get_enum_member_count(replaced) == 2


@min_ida_version('9.6')
def test_enum_builder_build_and_save_shared_member_names(test_env):
    """Test that build_and_save leaves the member names of other enums alone."""
    db = test_env

    owner = (
        db.types.create_enum('NameOwner')
        .add_member('Taken', 1)
        .add_member('Kept', 2)
        .build_and_save()
    )
    taker = db.types.create_enum('NameTaker').add_member('Taken', 3).build_and_save()
    assert db.types.get_enum_member_by_name(taker, 'Taken').value == 3

    taker = db.types.create_enum('NameTaker').add_member('Taken', 4).build_and_save(replace=True)
    assert db.types.get_enum_member_by_name(taker, 'Taken').value == 4
    assert [member.name for member in db.types.get_enum_members(owner)] == ['Taken', 'Kept']
    assert db.types.get_enum_member_by_name(owner, 'Taken').value == 1


@max_ida_version('9.5')
def test_enum_builder_build_and_save_unique_member_names(test_env):
    """Test that before IDA 9.6 build_and_save takes member names from other enums."""
    db = test_env

    owner = (
        db.types.create_enum('NameOwner')
        .add_member('Taken', 1)
        .add_member('Kept', 2)
        .build_and_save()
    )
    taker = db.types.create_enum('NameTaker').add_member('Taken', 3)
    with pytest.raises(DatabaseError):
        taker.build_and_save()
    assert [member.name for member in db.types.get_enum_members(owner)] == ['Taken', 'Kept']

    taker.build_and_save(replace=True)
    assert [member.name for member in db.types.get_enum_members(owner)] == ['Kept']
    assert db.types.get_enum_member_by_name(db.types.get_by_name('NameTaker'), 'Taken').value == 3

    alias = db.types.create_enum('AllNamesOwner').add_member('Only', 1).build_and_save()
    db.types.create_enum('AllNamesTaker').add_member('Only', 2).build_and_save(replace=True)
    assert alias.is_typedef()
    assert alias.get_next_type_name() == 'AllNamesTaker'


def test_create_primitive_signed_and_unsigned(test_env):
    """Test that create_primitive produces correct signed/unsigned types for all sizes."""
    db = test_env

    for size in (1, 2, 4, 8):
        signed_t = db.types.create_primitive(size, signed=True)
        unsigned_t = db.types.create_primitive(size, signed=False)

        assert signed_t.is_signed(), f'size={size} should be signed'
        assert unsigned_t.is_unsigned(), f'size={size} should be unsigned'
        assert signed_t.get_size() == size
        assert unsigned_t.get_size() == size
        assert signed_t != unsigned_t


def test_create_primitive_default_is_signed(test_env):
    """Test that create_primitive defaults to signed."""
    db = test_env

    default_t = db.types.create_primitive(4)
    assert default_t.is_signed()


def test_create_primitive_invalid_size(test_env):
    """Test that create_primitive rejects invalid sizes."""
    db = test_env

    for size in (0, 3, 5, 7, 16):
        with pytest.raises(InvalidParameterError):
            db.types.create_primitive(size)


def _char_int_struct(db, name):
    return (
        db.types.create_struct(name)
        .add_member('a', db.types.create_primitive(1))
        .add_member('b', db.types.create_primitive(4))
    )


def _udt(struct_type):
    udt = ida_typeinf.udt_type_data_t()
    assert struct_type.get_udt_details(udt)
    return udt


def test_struct_builder_packed(test_env):
    """Test that set_packed removes the padding."""
    db = test_env

    natural = _char_int_struct(db, 'Natural').build()
    udt = _udt(natural)
    assert natural.get_size() == 8
    assert udt.effalign == 4
    assert not udt.taudt_bits & ida_typeinf.TAUDT_UNALIGNED
    assert [m.offset // 8 for m in udt] == [0, 4]

    packed = _char_int_struct(db, 'Packed').set_packed().build()
    udt = _udt(packed)
    assert packed.get_size() == 5
    assert udt.effalign == 1
    assert udt.taudt_bits & ida_typeinf.TAUDT_UNALIGNED
    assert [m.offset // 8 for m in udt] == [0, 1]

    unpacked = _char_int_struct(db, 'Unpacked').set_packed().set_packed(False).build()
    udt = _udt(unpacked)
    assert unpacked.get_size() == 8
    assert not udt.taudt_bits & ida_typeinf.TAUDT_UNALIGNED
    assert [m.offset // 8 for m in udt] == [0, 4]


def test_struct_builder_alignment(test_env):
    """Test that set_alignment sets a minimum alignment."""
    db = test_env

    for alignment, size, effalign, sda in (
        (1, 8, 4, 1),
        (2, 8, 4, 2),
        (16, 16, 16, 5),
        (2**14, 2**14, 2**14, 15),
    ):
        aligned = _char_int_struct(db, f'Align{alignment}').set_alignment(alignment).build()
        udt = _udt(aligned)
        assert aligned.get_size() == size
        assert udt.effalign == effalign
        assert udt.sda == sda
        assert [m.offset // 8 for m in udt] == [0, 4]

    packed_aligned = _char_int_struct(db, 'PackedAlign16').set_packed().set_alignment(16).build()
    udt = _udt(packed_aligned)
    assert packed_aligned.get_size() == 16
    assert udt.effalign == 16
    assert udt.sda == 5
    assert udt.taudt_bits & ida_typeinf.TAUDT_UNALIGNED
    assert [m.offset // 8 for m in udt] == [0, 1]

    for alignment in (0, 3, 2**15, 16.0):
        with pytest.raises(InvalidParameterError):
            db.types.create_struct('BadAlign').set_alignment(alignment)  # type: ignore


def test_struct_builder_member_offset(test_env):
    """Test that add_member places a member at its explicit byte offset."""
    db = test_env
    int1 = db.types.create_primitive(1)
    int4 = db.types.create_primitive(4)
    int8 = db.types.create_primitive(8)

    def members(struct_type):
        return [(m.name, m.offset // 8, m.is_gap()) for m in _udt(struct_type)]

    # Offsets of the natural layout add no gaps
    natural = (
        db.types.create_struct('NaturalOffsets')
        .add_member('a', int4, offset=0)
        .add_member('b', int4, offset=4)
        .build()
    )
    assert natural.get_size() == 8
    assert members(natural) == [('a', 0, False), ('b', 4, False)]

    # A gap in front of the first member, a member after one with an offset
    gapped = (
        db.types.create_struct('GappedOffsets')
        .add_member('a', int4, offset=0x10)
        .add_member('b', int4, offset=0x20)
        .add_member('c', int8)
        .build()
    )
    assert gapped.get_size() == 0x30
    assert members(gapped) == [
        ('_pad0', 0, True),
        ('a', 0x10, False),
        ('_pad14', 0x14, True),
        ('b', 0x20, False),
        ('c', 0x28, False),
    ]

    # Only a packed struct can hold a member at an unaligned offset
    packed = (
        db.types.create_struct('PackedOffsets')
        .set_packed()
        .add_member('a', int1)
        .add_member('b', int4, offset=6)
        .build()
    )
    assert packed.get_size() == 10
    assert members(packed) == [('a', 0, False), ('_pad1', 1, True), ('b', 6, False)]
    with pytest.raises(DatabaseError):
        db.types.create_struct('Unaligned').add_member('a', int1).add_member(
            'b', int4, offset=6
        ).build()

    aligned = (
        db.types.create_struct('AlignedOffsets')
        .set_alignment(16)
        .add_member('a', int4)
        .add_member('b', int4, offset=8)
        .build()
    )
    assert aligned.get_size() == 16
    assert members(aligned) == [('a', 0, False), ('_pad4', 4, True), ('b', 8, False)]

    # A member that follows a struct ending with padding
    tail_padded = (
        db.types.create_struct('TailPadded').add_member('a', int8).add_member('b', int1).build()
    )
    assert tail_padded.get_size() == 16
    after_tail_padded = (
        db.types.create_struct('AfterTailPadded')
        .add_member('t', tail_padded)
        .add_member('n', int8, offset=16)
        .add_member('m', int1, offset=32)
        .build()
    )
    assert members(after_tail_padded) == [
        ('t', 0, False),
        ('n', 16, False),
        ('_pad18', 24, True),
        ('m', 32, False),
    ]

    saved = (
        db.types.create_struct('SavedOffsets')
        .add_member('a', int4)
        .add_member('b', int4, offset=8)
        .build_and_save()
    )
    assert members(saved) == [('a', 0, False), ('_pad4', 4, True), ('b', 8, False)]
    assert members(db.types.get_by_name('SavedOffsets')) == members(saved)

    # A member named like the padding in front of it keeps its name
    same_name = (
        db.types.create_struct('PadNamedMember')
        .add_member('a', int4)
        .add_member('_pad4', int4, offset=8)
        .add_member('_pad4_', int4, offset=16)
        .build()
    )
    assert members(same_name) == [
        ('a', 0, False),
        ('_pad4__', 4, True),
        ('_pad4', 8, False),
        ('_padC', 12, True),
        ('_pad4_', 16, False),
    ]

    # Offsets inside or before the previous member
    for first, second in ((0, 0), (0, 2), (8, 0), (-4, None)):
        with pytest.raises(DatabaseError):
            db.types.create_struct('BadOffsets').add_member('a', int4, offset=first).add_member(
                'b', int4, offset=second
            ).build()


def test_enum_builder_base_size(test_env):
    """Test that base_size sets the enum width, and None keeps the database default."""
    db = test_env

    default = db.types.create_enum('DefaultWidth').add_member('A', 1).build()
    edt = ida_typeinf.enum_type_data_t()
    assert default.get_enum_details(edt)
    assert default.get_size() == ida_ida.inf_get_cc_size_e()
    assert edt.bte & ida_typeinf.BTE_SIZE_MASK == 0

    for size, size_bits in ((1, 1), (2, 2), (4, 3), (8, 4)):
        enum_type = db.types.create_enum(f'Width{size}', base_size=size).add_member('A', 1).build()
        edt = ida_typeinf.enum_type_data_t()
        assert enum_type.get_enum_details(edt)
        assert enum_type.get_size() == size
        assert edt.bte & ida_typeinf.BTE_SIZE_MASK == size_bits

    for size in (0, 3, 16, 4.0):
        with pytest.raises(InvalidParameterError):
            db.types.create_enum('BadWidth', base_size=size)  # type: ignore


def test_enum_builder_bitmask(test_env):
    """Test that set_bitmask builds a bitmask enum."""
    db = test_env

    flags = db.types.create_enum('Flags', base_size=1).add_member('READ', 1).add_member('RW', 6)
    bitmask = flags.set_bitmask().build()
    assert bitmask.is_bitmask_enum()
    assert bitmask.get_size() == 1
    assert not flags.set_bitmask(False).build().is_bitmask_enum()

    zero = db.types.create_enum('ZeroFlag').add_member('NONE', 0).add_member('READ', 1)
    with pytest.raises(DatabaseError):
        zero.set_bitmask().build()
    trailing_zero = (
        db.types.create_enum('TrailingZero').add_member('READ', 1).add_member('NONE', 0)
    )
    assert trailing_zero.set_bitmask().build().is_bitmask_enum()


def test_func_type_builder_calling_convention(test_env):
    """Test that set_calling_convention and set_variadic set the calling convention."""
    db = test_env
    int4 = db.types.create_primitive(4)

    def builder():
        return db.types.create_func_type().set_return_type(int4).add_argument('a', int4)

    def keywords(func_type):
        """Calling convention keywords in the printed type: only explicit ones print."""
        printed = func_type.dstr()
        return [k for k in ('__cdecl', '__stdcall', '__fastcall', '__thiscall') if k in printed]

    assert keywords(builder().build()) == []
    for convention, expected in (
        (CallingConvention.CDECL, ['__cdecl']),
        (CallingConvention.STDCALL, ['__stdcall']),
        (CallingConvention.FASTCALL, ['__fastcall']),
        (CallingConvention.THISCALL, ['__thiscall']),
        (CallingConvention.DEFAULT, []),
    ):
        assert keywords(builder().set_calling_convention(convention).build()) == expected, (
            convention
        )

    for convention in (None, CallingConvention.CDECL, CallingConvention.DEFAULT):
        variadic = builder().set_variadic()
        if convention is not None:
            variadic.set_calling_convention(convention)
        func_type = variadic.build()
        assert func_type.is_vararg_cc(), convention
        assert keywords(func_type) == [], convention
        assert func_type.get_nargs() == 1, convention
    assert not builder().set_variadic().set_variadic(False).build().is_vararg_cc()

    for convention in (
        CallingConvention.STDCALL,
        CallingConvention.FASTCALL,
        CallingConvention.THISCALL,
    ):
        with pytest.raises(InvalidParameterError):
            builder().set_calling_convention(convention).set_variadic().build()

    with pytest.raises(InvalidParameterError):
        builder().set_calling_convention('cdecl')  # type: ignore


def test_pointer_followed_at_idb(test_env):
    """Test that pointers are dereferenced when parsing from IDB (default behavior)."""
    db = test_env
    import ida_bytes
    from ida_idaapi import object_t

    int_type = db.types.create_primitive(4)
    ptr_type = db.types.create_pointer(int_type)

    struct_type = (
        db.types.create_struct('PtrFollow')
        .add_member('value', int_type)
        .add_member('ptr', ptr_type)
        .build()
    )

    # Write a known value at the target address (in .data)
    ida_bytes.put_dword(0x340, 0xDEAD)

    # Store struct with pointer to that address (in .data)
    db.types.store_object_at(0x330, struct_type, {'value': 42, 'ptr': 0x340})

    # Default: pointer is dereferenced, returns the value at 0x340
    retrieved = db.types.parse_object_at(0x330, struct_type)
    assert retrieved.value == 42
    assert retrieved.ptr == 0xDEAD


def test_pointer_ignored_at_idb(test_env):
    """Test that IGNORE_PTRS returns raw pointer addresses from IDB."""
    db = test_env
    import ida_bytes

    int_type = db.types.create_primitive(4)
    ptr_type = db.types.create_pointer(int_type)

    struct_type = (
        db.types.create_struct('PtrIgnore')
        .add_member('value', int_type)
        .add_member('ptr', ptr_type)
        .build()
    )

    ida_bytes.put_dword(0x340, 0xDEAD)
    db.types.store_object_at(0x330, struct_type, {'value': 42, 'ptr': 0x340})

    # IGNORE_PTRS: pointer is NOT dereferenced, returns the address itself
    retrieved = db.types.parse_object_at(0x330, struct_type, ObjectIOFlags.IGNORE_PTRS)
    assert retrieved.value == 42
    assert retrieved.ptr == 0x340


def test_pointer_to_struct_followed_at_idb(test_env):
    """Test that a pointer to a struct is dereferenced into a nested object_t."""
    db = test_env
    import ida_bytes
    from ida_idaapi import object_t

    int_type = db.types.create_primitive(4)
    inner_type = (
        db.types.create_struct('PtrInner')
        .add_member('a', int_type)
        .add_member('b', int_type)
        .build()
    )
    outer_type = (
        db.types.create_struct('PtrOuter')
        .add_member('id', int_type)
        .add_member('data', db.types.create_pointer(inner_type))
        .build()
    )

    # Write inner struct at 0x340 (in .data)
    ida_bytes.put_dword(0x340, 0xAA)
    ida_bytes.put_dword(0x344, 0xBB)

    # Store outer with pointer to inner (in .data)
    db.types.store_object_at(0x330, outer_type, {'id': 1, 'data': 0x340})

    # Default: pointer followed, data is a nested object_t
    retrieved = db.types.parse_object_at(0x330, outer_type)
    assert retrieved.id == 1
    assert isinstance(retrieved.data, object_t)
    assert retrieved.data.a == 0xAA
    assert retrieved.data.b == 0xBB

    # IGNORE_PTRS: data is the raw address
    retrieved2 = db.types.parse_object_at(0x330, outer_type, ObjectIOFlags.IGNORE_PTRS)
    assert retrieved2.id == 1
    assert retrieved2.data == 0x340


def test_pointer_lost_in_bytes_without_ignore_ptrs(test_env):
    """Test that pointer values are zeroed when parsing from bytes without IGNORE_PTRS."""
    db = test_env

    int_type = db.types.create_primitive(4)
    ptr_type = db.types.create_pointer(int_type)

    struct_type = (
        db.types.create_struct('PtrBytes')
        .add_member('value', int_type)
        .add_member('ptr', ptr_type)
        .build()
    )

    packed = db.types.serialize_object_to_bytes(struct_type, {'value': 42, 'ptr': 0x200})

    # Default from bytes: no IDB context, pointer value is lost (zeroed)
    retrieved = db.types.parse_object_from_bytes(struct_type, packed)
    assert retrieved.value == 42
    assert retrieved.ptr == 0

    # IGNORE_PTRS from bytes: pointer value is preserved
    retrieved2 = db.types.parse_object_from_bytes(struct_type, packed, ObjectIOFlags.IGNORE_PTRS)
    assert retrieved2.value == 42
    assert retrieved2.ptr == 0x200


def test_object_io_flags_values():
    """Test that ObjectIOFlags match the underlying IDA SDK constants."""
    from ida_typeinf import PIO_IGNORE_PTRS, PIO_NOATTR_FAIL

    assert ObjectIOFlags.NONE == 0
    assert ObjectIOFlags.NOATTR_FAIL == PIO_NOATTR_FAIL
    assert ObjectIOFlags.IGNORE_PTRS == PIO_IGNORE_PTRS

    # Test flag combination
    combined = ObjectIOFlags.NOATTR_FAIL | ObjectIOFlags.IGNORE_PTRS
    assert combined == PIO_NOATTR_FAIL | PIO_IGNORE_PTRS
