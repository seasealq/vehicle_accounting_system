import pytest
from ipaddress import IPv4Network
from addressing import build_plan, check_hosts, check_plan, considers_local, prefix_for

P3={"users":50,"servers":24,"admin":12,"logs":4}

def test_variant19_manual_boundaries():
    p=build_plan("10.59.0.0/24",P3)
    assert [(x["network"],x["gateway"],x["broadcast"],x["required"],x["capacity"]) for x in p]==[("10.59.0.0/25","10.59.0.1","10.59.0.127",64,126),("10.59.0.128/26","10.59.0.129","10.59.0.191",31,62),("10.59.0.192/27","10.59.0.193","10.59.0.223",16,30),("10.59.0.224/29","10.59.0.225","10.59.0.231",6,6)]
    assert check_plan("10.59.0.0/24",p)==[]

def test_reference_and_flsm():
    d={"users":40,"servers":16,"admin":8,"logs":4}
    assert sum(IPv4Network(x["network"]).num_addresses for x in build_plan("10.11.0.0/24",d))==120
    with pytest.raises(ValueError,match="PARENT_TOO_SMALL"): build_plan("10.59.0.0/24",P3,method="flsm")

def test_negative_cases():
    p=build_plan("10.59.0.0/24",P3); bad=[dict(x) for x in p]; bad[0]["required"]=127
    assert "CAPACITY:users" in check_plan("10.59.0.0/24",bad)
    bad=[dict(x) for x in p]; bad[0]["gateway"]="10.59.0.0"
    assert "GATEWAY:users" in check_plan("10.59.0.0/24",bad)
    assert "DUPLICATE_ADDRESS:db" in check_hosts(p,[("app","servers","10.59.0.130"),("db","servers","10.59.0.130")])
    for address in ("10.59.0.0", "10.59.0.127", "10.59.0.129"):
        assert check_hosts(p,[("node","users",address)])

def test_gateway_errors_and_overlap():
    p=build_plan("10.59.0.0/24",P3)
    for address in ("10.59.0.129", "10.59.0.0", "10.59.0.127"):
        bad=[dict(x) for x in p]; bad[0]["gateway"]=address
        assert "GATEWAY:users" in check_plan("10.59.0.0/24",bad)
    bad=[dict(x) for x in p]; bad[1]["network"]="10.59.0.128/25"
    assert any(e.startswith("OVERLAP:servers:") for e in check_plan("10.59.0.0/24",bad))

def test_locality_and_growth_boundary():
    assert not considers_local("10.59.0.10/26","10.59.0.70") and considers_local("10.59.0.70/24","10.59.0.10")
    assert [prefix_for(d+(d*25+99)//100+1) for d in (48,49,50)]==[26,25,25]

@pytest.mark.parametrize("parent,demands",[("10.59.0.1/24",P3),("8.8.8.0/24",P3),("10.59.0.0/24",{})])
def test_invalid_inputs(parent,demands):
    with pytest.raises(ValueError): build_plan(parent,demands)

def test_types_and_methods():
    with pytest.raises(ValueError,match="INVALID_DEVICE_COUNT"): build_plan("10.59.0.0/24",{"users":True})
    with pytest.raises(ValueError,match="INVALID_GROWTH"): build_plan("10.59.0.0/24",P3,growth_percent=True)
    with pytest.raises(ValueError,match="UNKNOWN_METHOD"): build_plan("10.59.0.0/24",P3,method="other")
    with pytest.raises(ValueError,match="INVALID_REQUIREMENT"): prefix_for(True)
