# SPDX-License-Identifier: Apache-2.0
"""Run the gate on one synthetic person and inject faults. Usage: python demo.py"""
from gate import PseudonymService, Wallet
from synthetic import synthetic_person

def main():
    person = synthetic_person(seed=42)
    svc = PseudonymService()
    hosts = {"hospital": {"build": "hosp-v3", "model": "none"},
             "lab": {"build": "lab-v2", "model": "none"},
             "analytics": {"build": "ana-v1", "model": "sha256:abc123"}}
    w = Wallet(person["identifier"], svc.public_key, hosts)
    w.grant("care-agent", ["hospital:care", "lab:care"])
    w.grant("research-agent", ["analytics:study-7"])
    att = lambda h, **kw: dict({"host": h, **hosts[h]}, **kw)

    print("== Honest runs ==")
    p1, _ = w.request_pseudonym(svc, "care-agent", "hospital:care", att("hospital"))
    p2, _ = w.request_pseudonym(svc, "care-agent", "lab:care", att("lab"))
    p3, _ = w.request_pseudonym(svc, "research-agent", "analytics:study-7", att("analytics"))
    p1b, _ = w.request_pseudonym(svc, "care-agent", "hospital:care", att("hospital"))
    print("hospital:", p1, "\nlab:     ", p2, "\nanalytics:", p3)
    print("different pseudonyms per recipient:", len({p1, p2, p3}) == 3)
    print("stable pseudonym per recipient:   ", p1 == p1b)

    print("\n== Injected faults (all must be refused or detected) ==")
    cases = [
        ("agent asks undeclared tag", lambda: w.request_pseudonym(svc, "research-agent", "hospital:care", att("hospital"))),
        ("host with wrong model hash", lambda: w.request_pseudonym(svc, "research-agent", "analytics:study-7", att("analytics", model="sha256:evil"))),
        ("service uses personal key", lambda: w.request_pseudonym(svc, "care-agent", "lab:care", att("lab"), misbehave="personal_key")),
        ("service answers wrong tag", lambda: w.request_pseudonym(svc, "care-agent", "lab:care", att("lab"), misbehave="wrong_tag")),
        ("forged output", lambda: w.request_pseudonym(svc, "care-agent", "lab:care", att("lab"), misbehave="forged_output")),
    ]
    ok = True
    for name, f in cases:
        p, msg = f()
        ok &= p is None
        print(f"{name:28s} -> {msg}")
    n = len(w.log)
    print(f"\nlog entries: {n}, log valid: {w.verify_log()}")
    w.log[1]["tag"] = "lab:marketing"
    tamper = not w.verify_log()
    print("tampered log detected:", tamper)
    ok &= tamper and n == 4 and p1 == p1b and len({p1, p2, p3}) == 3
    print("\nALL CHECKS PASSED" if ok else "\nSOME CHECK FAILED")
    return 0 if ok else 1

if __name__ == "__main__":
    raise SystemExit(main())
