#!/usr/bin/env python3
"""RH-1 v5 release checker (v3.3 decision logic unchanged; binding off locked main; consumed binding recorded) (paper; closes Master's v3.1 gaps 1, 2 and 4).
Runs OUTSIDE the candidate repo as checker.yml in the separate repo tb1-rh1-checker, authenticated as GitHub App
tb1-rh1-gate (rh-env's only protection rule). The run id given to it is only a POINTER: authorization comes from the
frozen approval record (APPROVED below, part of this packet and approved by Master), not from the dispatcher.

Authorization rule (independent of who dispatches the checker):
  The authorized run for a slot is the UNIQUE run with event=push, head_branch=<slot>, head_sha=APPROVED commit,
  path=WORKFLOW_PATH. A tag push happens once per slot (ruleset: no update/delete), so this is fixed by the frozen
  record, not by arrival order. Only that run, at attempt 1, may cause the lock to be created or the deployment approved.

Gate verification (gap 1), all required before any lock or decision:
  - GET .../environments/rh-env/deployment_protection_rules → exactly ONE rule, enabled, app.slug == tb1-rh1-gate
  - GET .../environments/rh-env → can_admins_bypass false, and protection_rules hold no required_reviewers and no
    wait_timer entry
  - GET .../actions/runs/{id}/pending_deployments → exactly one entry, environment.name == rh-env
  - GET .../actions/runs/{id}/attempts/1 → run_attempt == 1 (attempt bound by the attempt-specific endpoint)
  - GET .../actions/runs/{id}/attempts/1/jobs → exactly one job "fetch", status 'waiting', run_id == {id}
    (v3.2: no reliance on a run_attempt field in job objects; the endpoint path binds the attempt)
Independent run binding (v4): authorized_runs.json is written by checker.yml from the rh1-key ENVIRONMENT VARIABLE
  RH1_AUTHORIZED_RUNS, set in Settings > Environments > rh1-key AFTER the push is observed and BEFORE the checker is
  dispatched. It names {slot: run_id} exactly. main stays locked (no commits). The transcript records the exact bytes
  consumed and their SHA-256 so they can be matched to Dare's own readback. GitHub cannot tell Dare from a dispatcher
  using Dare's signed-in session: this is an owner-procedure control, not a cryptographic one. Missing/ambiguous = COULD_NOT_ACT.
Lock (gap 2): annotated tag rh1-lock-<slot> with message "rh1 slot <slot> run <id> attempt 1 commit <sha>".
  Created ONLY for the authorized run. Unauthorized runs NEVER issue any write (no tag object, no create-ref).
  EXISTING_LOCK is reported only when the lock is read back AND its message parses as
  "rh1 slot <slot> run <digits> attempt 1 commit <sha>"; anything else = COULD_NOT_ACT. If the authorized run's own
  create-ref returns 422, the lock is re-read and classified the same way (no blind label).
Exit codes: 0 APPROVED, 3 REJECTED, 2 COULD_NOT_ACT (e.g. run unreadable / gate config wrong: nothing decided)."""
import argparse, json, subprocess, sys, datetime, re, os

APPROVED = {  # frozen approval record (Master-approved packet); no runtime input can change it
    "candidate_repo": "darebear7690/tb1-rh1-rehearsal",
    "commit": "ce88f19ccf0975b2b84469e8d8108ce6aef5e639",        # deterministic root commit X (see RUNBOOK §2)
    "workflow_path": ".github/workflows/rehearsal.yml",
    "workflow_blob": "702aa4ebf8b68fe73ee20d462da6345b243d4da3",
    "env": "rh-env",
    "app_slug": "tb1-rh1-gate",
    "slots": ["rh-go", "rh-timeout", "rh-wrongproj", "rh-badmeta", "rh-dw", "rh-dw2"],
    "fetch_job_name": "fetch",
}

def gh(method, path, fields=None):
    cmd = ["gh", "api", "-i", "--method", method, path]
    for k, v in (fields or {}).items(): cmd += ["-f", f"{k}={v}"]
    p = subprocess.run(cmd, capture_output=True, text=True)
    raw = p.stdout
    head, _, body = raw.partition("\r\n\r\n") if "\r\n\r\n" in raw else raw.partition("\n\n")
    status = int(head.split()[1]) if head.startswith("HTTP/") else None
    try: data = json.loads(body) if body.strip() else None
    except ValueError: data = None
    return status, data, (p.stderr or "")[-500:]

LOCK_RE = re.compile(r"^rh1 slot (rh-[a-z0-9]+) run ([0-9]{1,20}) attempt 1 commit ([0-9a-f]{40})$")

def load_authorized_runs(path):
    """Owner-written binding {slot: run_id}. Strict: every key an approved slot, every value a digit string."""
    try: d = json.load(open(path))
    except Exception: return None
    if not isinstance(d, dict) or not d: return None
    for k, v in d.items():
        if k not in APPROVED["slots"] or not isinstance(v, str) or not re.fullmatch(r"[0-9]{1,20}", v): return None
    return d

def main():
    a = argparse.ArgumentParser(); a.add_argument("--run-id", required=True); a.add_argument("--transcript", required=True)
    a.add_argument("--authorized-runs", default="authorized_runs.json")
    o = a.parse_args(); R = APPROVED["candidate_repo"]
    T = {"time_utc": datetime.datetime.utcnow().isoformat() + "Z", "approved_record": APPROVED, "run_id_pointer": o.run_id, "steps": []}
    def log(n, st, d, extra=None): T["steps"].append({"step": n, "http": st, "data": d, **(extra or {})})
    def finish(dec, why, code):
        T["decision"], T["reason"] = dec, why; json.dump(T, open(o.transcript, "w"), indent=1); print(dec, why); sys.exit(code)
    def review(state, comment):
        return gh("POST", f"repos/{R}/actions/runs/{o.run_id}/deployment_protection_rule",
                  {"environment_name": APPROVED["env"], "state": state, "comment": comment[:250]})
    def reject(why):
        st, d, e = review("rejected", f"rh1_checker: {why}"); log("reject", st, d, {"stderr": e})
        if st not in (200, 204): finish("COULD_NOT_REJECT", why, 2)
        finish("REJECTED", why, 3)

    # --- the run (pointer) ---
    st, run, e = gh("GET", f"repos/{R}/actions/runs/{o.run_id}")
    log("get_run", st, run and {k: run.get(k) for k in ("id", "run_attempt", "event", "head_branch", "head_sha", "path", "status")}, {"stderr": e})
    if st != 200 or not isinstance(run, dict): finish("COULD_NOT_ACT", "run not readable; nothing decided", 2)
    slot, attempt = run.get("head_branch"), run.get("run_attempt")
    if slot not in APPROVED["slots"]: finish("COULD_NOT_ACT", f"head_branch {slot!r} is not an approved slot; nothing decided", 2)

    # --- gap 1: exact gate configuration ---
    st, rules, e = gh("GET", f"repos/{R}/environments/{APPROVED['env']}/deployment_protection_rules"); log("get_custom_rules", st, rules, {"stderr": e})
    cr = (rules or {}).get("custom_deployment_protection_rules", []) if st == 200 else None
    rule_ok = cr is not None and len(cr) == 1 and cr[0].get("enabled") is True and cr[0].get("app", {}).get("slug") == APPROVED["app_slug"]
    st, envc, e = gh("GET", f"repos/{R}/environments/{APPROVED['env']}"); log("get_environment", st, envc, {"stderr": e})
    types = [r.get("type") for r in (envc or {}).get("protection_rules", [])] if st == 200 else None
    env_ok = types is not None and (envc or {}).get("can_admins_bypass") is False and "required_reviewers" not in types and "wait_timer" not in types
    st, pend, e = gh("GET", f"repos/{R}/actions/runs/{o.run_id}/pending_deployments"); log("get_pending_deployments", st, pend, {"stderr": e})
    pend_ok = st == 200 and isinstance(pend, list) and len(pend) == 1 and pend[0].get("environment", {}).get("name") == APPROVED["env"]
    st, att, e = gh("GET", f"repos/{R}/actions/runs/{o.run_id}/attempts/1"); log("get_attempt_1", st, att and {k: att.get(k) for k in ("id", "run_attempt", "status")}, {"stderr": e})
    att_ok = st == 200 and isinstance(att, dict) and att.get("run_attempt") == 1 and str(att.get("id")) == str(o.run_id)
    st, jobs, e = gh("GET", f"repos/{R}/actions/runs/{o.run_id}/attempts/1/jobs"); log("get_attempt_1_jobs", st, jobs and [{k: j.get(k) for k in ("id", "name", "status", "run_id")} for j in jobs.get("jobs", [])], {"stderr": e})
    fj = [j for j in (jobs or {}).get("jobs", []) if j.get("name") == APPROVED["fetch_job_name"]] if st == 200 and isinstance(jobs, dict) else []
    job_ok = att_ok and attempt == 1 and len(fj) == 1 and fj[0].get("status") == "waiting" and str(fj[0].get("run_id")) == str(o.run_id)
    T["gate"] = {"custom_rule_exact": rule_ok, "env_no_reviewers_no_bypass": env_ok, "pending_for_rh_env": pend_ok, "attempt_1_bound": att_ok, "fetch_job_waiting_attempt_1": job_ok}
    if not (rule_ok and env_ok): finish("COULD_NOT_ACT", "rh-env gate is not exactly the approved configuration; STOP", 2)
    if not pend_ok: finish("COULD_NOT_ACT", "no waiting rh-env request for this run; nothing decided", 2)

    # --- gap 2: authorization from the frozen record + owner-written run binding, not the dispatcher ---
    bound = load_authorized_runs(o.authorized_runs)
    try: braw = open(o.authorized_runs, "rb").read()
    except Exception: braw = b""
    import hashlib
    T["authorized_runs_binding"] = {"file": o.authorized_runs, "source": "rh1-key env var RH1_AUTHORIZED_RUNS", "parsed": bound,
                                    "consumed_sha256": hashlib.sha256(braw).hexdigest(), "consumed_bytes": braw.decode("utf-8", "replace"),
                                    "checker_commit": os.environ.get("GITHUB_SHA"), "checker_ref": os.environ.get("GITHUB_REF")}
    if bound is None or slot not in bound: finish("COULD_NOT_ACT", f"no owner binding for slot {slot}; nothing decided", 2)
    if os.environ.get("GITHUB_REF") != "refs/heads/main": finish("COULD_NOT_ACT", "checker not running from protected main (GITHUB_REF missing or other); nothing decided", 2)
    st, lst, e = gh("GET", f"repos/{R}/actions/workflows/rehearsal.yml/runs?event=push&branch={slot}&head_sha={APPROVED['commit']}&per_page=100")
    cands = [r for r in (lst or {}).get("workflow_runs", []) if r.get("event") == "push" and r.get("head_branch") == slot
             and r.get("head_sha") == APPROVED["commit"] and r.get("path") == APPROVED["workflow_path"]] if st == 200 else None
    log("list_authorized_candidates", st, cands and [c.get("id") for c in cands], {"stderr": e})
    if cands is None: finish("COULD_NOT_ACT", "authorized-run lookup failed; nothing decided", 2)
    st, blob, e = gh("GET", f"repos/{R}/contents/{APPROVED['workflow_path']}?ref={run.get('head_sha')}")
    log("get_workflow_blob", st, blob and {"sha": blob.get("sha")}, {"stderr": e})
    match = {"event_push": run.get("event") == "push", "commit": run.get("head_sha") == APPROVED["commit"],
             "workflow_path": run.get("path") == APPROVED["workflow_path"],
             "workflow_blob": st == 200 and isinstance(blob, dict) and blob.get("sha") == APPROVED["workflow_blob"],
             "attempt_1": attempt == 1, "fetch_job_waiting_attempt_1": job_ok,
             "owner_bound_run_id": bound[slot] == str(o.run_id),
             "unique_authorized": len(cands) == 1 and str(cands[0].get("id")) == str(o.run_id)}
    T["authorization"] = match
    authorized = all(match.values())

    lock_ref = f"tags/rh1-lock-{slot}"
    mine = f"rh1 slot {slot} run {o.run_id} attempt 1 commit {APPROVED['commit']}"

    def read_lock(step):
        """Returns ('absent', None) | ('valid', (run, msg)) | ('invalid', reason). Read-only."""
        st, lk, e = gh("GET", f"repos/{R}/git/ref/{lock_ref}"); log(step, st, lk, {"stderr": e})
        if st == 404: return "absent", None
        if st != 200 or not isinstance(lk, dict) or lk.get("object", {}).get("type") != "tag": return "invalid", f"lock ref HTTP {st} / not an annotated tag"
        st2, lt, e2 = gh("GET", f"repos/{R}/git/tags/{lk['object']['sha']}"); log(step + "_tag", st2, lt and {"message": lt.get("message"), "object": lt.get("object")}, {"stderr": e2})
        if st2 != 200 or not isinstance(lt, dict): return "invalid", f"lock tag HTTP {st2}"
        msg = (lt.get("message") or "").splitlines()[0] if lt.get("message") else ""
        m = LOCK_RE.match(msg)
        if not m or m.group(1) != slot or m.group(3) != APPROVED["commit"] or lt.get("object", {}).get("sha") != APPROVED["commit"]:
            return "invalid", f"lock message/object not in the approved format: {msg[:120]!r}"
        return "valid", (m.group(2), msg)

    state, info = read_lock("get_lock")
    if state == "invalid": finish("COULD_NOT_ACT", info + "; nothing decided", 2)
    if state == "valid":   # verified existing lock naming its original run and attempt
        orig_run, msg = info
        if orig_run == str(o.run_id): finish("COULD_NOT_ACT", "lock already names this run; a second decision is refused (no re-approval)", 2)
        reject(f"EXISTING_LOCK [{msg}]; this run is {o.run_id} attempt {attempt}")   # no write was issued
    if not authorized:
        reject("NOT_AUTHORIZED: " + ",".join(k for k, v in match.items() if not v))   # no write was issued
    # ---- only the authorized run reaches any write ----
    st, tag, e = gh("POST", f"repos/{R}/git/tags", {"tag": f"rh1-lock-{slot}", "message": mine, "object": APPROVED["commit"], "type": "commit"})
    log("create_lock_tag_object", st, tag and {"sha": tag.get("sha")}, {"stderr": e})
    if st != 201 or not isinstance(tag, dict): reject("lock tag object not created; fail closed")
    st, ref, e = gh("POST", f"repos/{R}/git/refs", {"ref": f"refs/{lock_ref}", "sha": tag["sha"]}); log("create_lock_ref", st, ref, {"stderr": e})
    if st == 422:   # someone else holds the slot: verify, never label blindly
        state, info = read_lock("reread_lock_after_422")
        if state == "valid": reject(f"EXISTING_LOCK [{info[1]}] (verified after 422); this run is {o.run_id} attempt {attempt}")
        finish("COULD_NOT_ACT", f"create-ref 422 but lock not verifiable ({info}); nothing approved", 2)
    if st != 201: reject(f"lock ref not created (HTTP {st}); fail closed")
    state, info = read_lock("verify_own_lock")
    if state != "valid" or info[0] != str(o.run_id): reject("own lock not verified after creation; fail closed")
    st, d, e = review("approved", f"rh1_checker: {mine}"); log("approve", st, d, {"stderr": e})
    if st not in (200, 204): finish("COULD_NOT_APPROVE", "approval call failed after lock; slot consumed, no secret released", 2)
    finish("APPROVED", mine, 0)

if __name__ == "__main__":
    main()
