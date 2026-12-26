# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Fixed synthetic D2.3 endpoint pairs and exact single-procedure grants.
# SPDX-AI-Date: 2026-12-25

"""Generate only the two pinned multi-procedure test profiles."""
import json

# Operation, caller role/service/SSN, receiver role/service/SSN, service flags.
CASES = {
    "query": ("sri-sm", ("smsc", "gmsc-a", 8), ("hlr", "hlr-a", 6), ""),
    "deliver": ("mt-forward-sm", ("smsc", "gmsc-a", 8), ("msc", "msc-a", 8), "MT"),
    "submit": ("mo-forward-sm", ("msc", "msc-a", 8), ("iwmsc", "smsc-a", 8), "MO"),
    "lookup": ("send-imsi-v2", ("smsc", "gmsc-a", 8), ("hlr", "hlr-a", 6), ""),
    "report": ("report-sm-delivery-status", ("smsc", "gmsc-a", 8), ("hlr", "hlr-a", 6), "Report"),
    "ready": ("ready-for-sm", ("vlr", "vlr-a", 7), ("hlr", "hlr-a", 6), "Ready"),
    "alert": ("alert-sc", ("hlr", "hlr-a", 6), ("iwmsc", "smsc-a", 8), "Alert"),
}
PINS = {"outbound": "61d249b305727cc37a230df7ca5aeeeca766b01a7adf313d59bf4d5928b8b770", "inbound": "52d639e735ad81042ecbdb9e5529ffc7e6207b8d5e1765cc6fa34c93968092da"}


def encode(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def party(ssn, digits):
    return dict(ssn=ssn, routeOnGT=True, globalTitle=dict(Digits=digits, NumberingPlan=1, NatureOfAddress=4))


def inputs(direction):
    if direction not in PINS:
        raise ValueError("unknown test direction")
    outbound = direction == "outbound"
    mo = dict(smsc="smsc-a", origins={"sub-a": "001010000000042"},
              messages={"submit-a": dict(recipient="sub-b", reference=7, text="Synthetic MO")})
    profile = dict(link="memory-a", gmsc="gmsc-a", hlr="hlr-a", serviceCentreAddress="99900002",
                   priority=True, allowedErrors=["unknownSubscriber"],
                   subscribers={"sub-a": "99900001234", "sub-b": "99900001235"},
                   routes={"route-a": dict(subscriber="sub-a", imsi="001010000000042",
                                           networkNodeNumber="99900003", servingNode="msc-a")},
                   limits=dict(pending=64, results=256, events=1024, rules=64),
                   ready=dict(bindingId="ready", vlr="vlr-a", imsis={"sub-a": "001010000000042"}),
                   report=dict(bindingId="report", serviceCentre="sc-a"),
                   alert=dict(bindingId="alert", iwmsc="smsc-a"), mo=mo)
    if outbound:
        mo.update(bindingId="submit", msc="msc-a")
        profile["mt"] = dict(lookupBinding="query", ttlMs=60000,
                             targets={"route-a": dict(bindingId="deliver", role="msc")},
                             messages={"delivery-a": dict(originator="Lab", text="Synthetic MT",
                                                         timestamp="2026-12-19T12:00:00Z")})
    else:
        mo["receivers"] = {"submit": dict(remotePeer="msc-a", imsiPolicy="required")}
    ep = dict(alias="lab-a", localNode="station-a", role="ipsp", mode="listen", local="10.97.0.1:2905",
              remote="10.97.0.2:2905", setupTimeoutMs=30000, aspUp="local", aspActive="local",
              dataProfile="hlr-cs", activationRC=0, inboundData=dict(na=8), outboundData=dict(na=8, rc=0),
              bindings=[])
    for index, (name, (_, caller, receiver, flag)) in enumerate(CASES.items(), 1):
        local, remote = (caller, receiver) if outbound else (receiver, caller)
        src = party(caller[2], f"99921{index:03d}")
        dst = party(receiver[2], "99900003" if name == "deliver" else f"99922{index:03d}")
        here, there = (src, dst) if outbound else (dst, src)
        entry = dict(id=name, role=local[0], localService=local[1], remotePeer=remote[1], sriPolicy="legacy",
                     limit=8, inbound=dict(opc=11, dpc=22, ni=2, called=here, calling=there),
                     outbound=dict(opc=22, dpc=11, ni=2, called=there, calling=here))
        if flag:
            entry[("originate" if outbound else "receive") + flag] = True
        if name == "lookup":
            entry["lookup"] = dict(sendIMSIv2=True)
        ep["bindings"].append(entry)
    return encode(profile), encode(ep)
