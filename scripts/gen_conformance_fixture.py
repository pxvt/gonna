#!/usr/bin/env python3
"""Re-types the project's conformance.json (47 cases) into testdata/, in the same schema.

Replace testdata/conformance.json with the original export whenever you have it on disk;
the Go test reads that format directly.
"""
import json, pathlib

root = pathlib.Path(__file__).resolve().parent.parent
subjects = {u["id"]: u for u in json.loads((root / "internal/authn/directory.json").read_text())}

I = "internal"
def inv(wh): return dict(type="inventory", warehouseId=wh, sensitivity=I)
def shp(**kw): return dict(type="shipment", sensitivity=I, **kw)
def order(value, by=None):
    r = dict(type="order", sensitivity=I, valueUSD=value)
    if by: r["createdBy"] = by
    return r
T = lambda t, **kw: dict(type=t, **kw)
HCM = "WH-HCM"
CARRIER_MASK = ["costUSD", "internalNotes", "valueUSD"]
RBAC = "rbac.no-permission"
def a(x): return "abac." + x

# id, subject, action, resource, env, deny rules, rbac granted, masks
cases = [
 (1,"u-hcm","read",inv(HCM),{},[],True,[]),
 (2,"u-hcm","read",inv("WH-HAN"),{},[a("site-scope")],True,[]),
 (3,"u-hcm","list",T("inventory"),{},[],True,[]),
 (4,"u-disp","read",T("shipment",sensitivity="confidential"),{},[a("clearance-level")],True,[]),
 (5,"u-fin","read",T("supplier",sensitivity="confidential"),{},[],True,[]),
 (6,"u-fin","read",T("supplier",sensitivity="confidential"),{"deviceTrusted":False},[a("untrusted-device")],True,[]),
 (7,"u-hcm","read",shp(hazmat=True,warehouseId=HCM),{},[],True,["costUSD"]),
 (8,"u-hcm","update",shp(hazmat=True,warehouseId=HCM),{},[a("hazmat-certification")],True,[]),
 (9,"u-disp","dispatch",shp(hazmat=True,warehouseId=HCM),{},[],True,["costUSD"]),
 (10,"u-fin","approve",order(85000,"u-x"),{},[a("approval-limit")],True,[]),
 (11,"u-mgr","approve",order(85000,"u-x"),{},[],True,[]),
 (12,"u-fin","approve",order(1000,"u-fin"),{},[a("separation-of-duties")],True,[]),
 (13,"u-hcm","update",inv(HCM),{"hour":23},[a("off-hours-writes")],True,[]),
 (14,"u-hcm","read",inv(HCM),{"hour":23},[],True,[]),
 (15,"u-admin","update",inv(HCM),{"hour":23},[],True,[]),
 (16,"u-carrier","read",shp(partnerOrg="VNEXPRESS"),{},[],True,CARRIER_MASK),
 (17,"u-carrier","read",shp(partnerOrg="GLOBALSHIP"),{},[a("partner-org-isolation")],True,[]),
 (18,"u-admin","read",T("monitor"),{"riskScore":85},[a("high-risk-session")],True,[]),
 (19,"u-fin","export",T("shipment"),{"network":"public"},[a("export-public-network")],True,[]),
 (20,"u-admin","update",T("policy"),{"mfa":False},[a("mfa-required-admin")],True,[]),
 (21,"u-disp","read",shp(),{},[],True,["costUSD"]),
 (22,"u-fin","read",shp(),{},[],True,[]),
 (23,"u-carrier","read",shp(partnerOrg="VNEXPRESS"),{},[],True,CARRIER_MASK),
 (24,"u-supplier","read",T("shipment"),{},[],False,[]),
 (25,"u-hcm","read",inv("WH-HAN"),{},[],True,[]),
 (26,"u-admin","read",T("monitor"),{"riskScore":79},[],True,[]),
 (27,"u-admin","read",T("monitor"),{"riskScore":80},[a("high-risk-session")],True,[]),
 (28,"u-hcm","update",inv(HCM),{"hour":5},[a("off-hours-writes")],True,[]),
 (29,"u-hcm","update",inv(HCM),{"hour":6},[],True,[]),
 (30,"u-hcm","update",inv(HCM),{"hour":21},[],True,[]),
 (31,"u-hcm","update",inv(HCM),{"hour":22},[a("off-hours-writes")],True,[]),
 (32,"u-fin","approve",order(50000,"u-x"),{},[],True,[]),
 (33,"u-fin","approve",order(50001,"u-x"),{},[a("approval-limit")],True,[]),
 (34,"u-disp","read",shp(),{},[],True,["costUSD"]),
 (35,"u-carrier","update",shp(partnerOrg="VNEXPRESS"),{"hour":23},[],True,CARRIER_MASK),
 (36,"u-hcm","update",shp(hazmat=True,warehouseId="WH-HAN"),{"hour":23},[a("site-scope"),a("hazmat-certification"),a("off-hours-writes")],True,[]),
 (37,"u-mgr","create",inv(HCM),{},[],True,[]),
 (38,"u-auditor","approve",order(100,"u-x"),{},[a("approval-limit")],False,[]),
 (39,"u-auditor","export",T("shipment"),{},[],False,[]),
 (40,"u-auditor","list",T("evidence"),{"deviceTrusted":False},[],True,[]),
 (41,"u-hcm","list",T("user"),{},[],False,[]),
 (42,"u-supplier","read",T("order",sensitivity=I,partnerOrg="TECHPARTS",warehouseId=HCM),{},[],True,["internalNotes","valueUSD"]),
 (43,"u-supplier","read",T("order",sensitivity=I,partnerOrg="FRESHFARM"),{},[a("partner-org-isolation")],True,[]),
 (44,"u-supplier","create",T("session"),{},[],True,[]),
 (45,"u-admin","read",T("policy"),{"mfa":False},[],True,[]),
 (46,"u-hcm","read",inv(HCM),{"deviceTrusted":False},[],True,[]),
 (47,"u-disp","create",order(10),{},[],False,[]),
]

out = []
for n, sub, action, res, env, deny, granted, masks in cases:
    version = 8 if n == 25 else 7
    c = dict(id=f"C{n:02d}", subject=sub, action=action, resource=res, env=env,
             expect=dict(effect="ALLOW" if granted and not deny else "DENY", rbacGranted=granted,
                         denyRules=deny, reasonCodes=([] if granted else [RBAC]) + deny,
                         maskFields=masks, policyVersion=version))
    if n == 25:
        c.update(disabledRules=[a("site-scope")], policyVersion=8)
    out.append(c)

doc = dict(policyVersion=7, defaultEnv=dict(hour=10, network="corp", deviceTrusted=True, mfa=True, riskScore=5),
           subjects=subjects, cases=out)
(root / "testdata").mkdir(exist_ok=True)
(root / "testdata/conformance.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n")
print(len(out), "cases")
