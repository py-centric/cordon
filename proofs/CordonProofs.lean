import Mathlib.Data.Finset.Basic

namespace CordonProofs

structure GateState where
  namespacesOk : Bool
  seccompOk : Bool
  apparmorOk : Bool
  bwrapOrLandlockOk : Bool
  l7EgressOk : Bool
  deriving DecidableEq, Repr

def fiveGatePermits (g : GateState) : Bool :=
  g.namespacesOk && g.seccompOk && g.apparmorOk && g.bwrapOrLandlockOk && g.l7EgressOk

theorem five_gate_fail_closed_namespaces (g : GateState) (h : g.namespacesOk = false) :
    fiveGatePermits g = false := by simp [fiveGatePermits, h]

theorem five_gate_fail_closed_seccomp (g : GateState) (h : g.seccompOk = false) :
    fiveGatePermits g = false := by simp [fiveGatePermits, h]

theorem five_gate_fail_closed_apparmor (g : GateState) (h : g.apparmorOk = false) :
    fiveGatePermits g = false := by simp [fiveGatePermits, h]

theorem five_gate_fail_closed_bwrap (g : GateState) (h : g.bwrapOrLandlockOk = false) :
    fiveGatePermits g = false := by simp [fiveGatePermits, h]

theorem five_gate_fail_closed_egress (g : GateState) (h : g.l7EgressOk = false) :
    fiveGatePermits g = false := by simp [fiveGatePermits, h]

theorem five_gate_permits_iff_all_true (g : GateState) :
    fiveGatePermits g = true <->
      g.namespacesOk = true ∧
      g.seccompOk = true ∧
      g.apparmorOk = true ∧
      g.bwrapOrLandlockOk = true ∧
      g.l7EgressOk = true := by
  simp [fiveGatePermits, Bool.and_eq_true]
  tauto

-- L7 egress policy: Deny overrides Allow; default is Deny
structure L7Policy where
  allowHosts : Finset String
  denyHosts : Finset String

def evaluateEgress (p : L7Policy) (host : String) : Bool :=
  if host ∈ p.denyHosts then false
  else if host ∈ p.allowHosts then true
  else false

theorem l7_deny_overrides_allow (p : L7Policy) (host : String) (hd : host ∈ p.denyHosts) :
    evaluateEgress p host = false := by
  simp [evaluateEgress, hd]

theorem l7_default_deny (p : L7Policy) (host : String)
    (hnd : host ∉ p.denyHosts) (hna : host ∉ p.allowHosts) :
    evaluateEgress p host = false := by
  simp [evaluateEgress, hnd, hna]

theorem profile_restriction_monotone (pStrict pBroad : L7Policy) (host : String)
    (hAllow : pStrict.allowHosts ⊆ pBroad.allowHosts)
    (hDeny : pBroad.denyHosts ⊆ pStrict.denyHosts)
    (hOk : evaluateEgress pStrict host = true) :
    evaluateEgress pBroad host = true := by
  unfold evaluateEgress at hOk ⊢
  split_ifs at hOk with hds has
  · have hndb : host ∉ pBroad.denyHosts := fun h => hds (hDeny h)
    have hab : host ∈ pBroad.allowHosts := hAllow has
    simp [hndb, hab]

end CordonProofs
