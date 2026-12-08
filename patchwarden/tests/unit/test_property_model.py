import json

import pytest

from patchwarden.errors import PropertyError
from patchwarden.properties.model import Property, PropertyKind, load_properties


def _base(**overrides):
    d = {
        "schema": "patchwarden.property/1", "id": "p1", "title": "t", "kind": "access_control",
        "template": "authority_integrity", "target": {"contract": "C"}, "params": {"variable": "owner"},
        "evidence": {"source": "user", "justification": "x"},
    }
    d.update(overrides)
    return d


def test_valid_property_roundtrip():
    p = Property.model_validate(_base())
    assert p.kind == PropertyKind.ACCESS_CONTROL
    assert p.params["variable"] == "owner"
    dumped = p.model_dump(by_alias=True)
    assert dumped["schema"] == "patchwarden.property/1"


def test_template_kind_mismatch_rejected():
    with pytest.raises(Exception):
        Property.model_validate(_base(kind="accounting"))  # authority_integrity is access_control


def test_missing_required_param_rejected():
    with pytest.raises(Exception):
        Property.model_validate(_base(params={}))


def test_unknown_template_rejected():
    with pytest.raises(Exception):
        Property.model_validate(_base(template="does_not_exist", kind="access_control"))


def test_sequence_depth_bounds():
    with pytest.raises(Exception):
        Property.model_validate(_base(bounds={"sequence_depth": 9}))


def test_extra_field_forbidden():
    with pytest.raises(Exception):
        Property.model_validate(_base(bogus=1))


def test_load_properties_set_and_single(tmp_path):
    single = tmp_path / "s.json"
    single.write_text(json.dumps(_base()))
    assert len(load_properties(single)) == 1

    pset = tmp_path / "set.json"
    pset.write_text(json.dumps({"schema": "patchwarden.property_set/1", "properties": [_base(), _base(id="p2")]}))
    assert len(load_properties(pset)) == 2


def test_load_invalid_raises_property_error(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(_base(kind="accounting")))
    with pytest.raises(PropertyError):
        load_properties(bad)
