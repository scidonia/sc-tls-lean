import Tls.Policy
import Lean

/-!
Executable control for the close and end-of-stream policy in `Tls.Policy`.

The control enumerates every event sequence whose length is zero through four (781 sequences) and
checks, for each one, that a clean end is justified by a peer close notification, that a transport
end before any close notification truncates the stream, and that a close start refuses writes. It
also checks terminal absorption for both terminal states under every event and a set of affirmative
traces, then prints one summary line per final-state class. It additionally runs affirmative controls
for the two detector guards, at concrete sequences where the detector must fire — and, for the
transport-end detector, must not fire when a close notification precedes the transport end — while
the resulting run must refuse writes or report a truncation. A failed assertion exits nonzero.

The `#print axioms` commands below, and the axiom assertion that follows them, record that the
three kernel-checked invariants depend only on the standard axioms `Classical.choice`, `Quot.sound`
and `propext`, and on no `sorryAx` or other axiom.
-/

open Tls.Policy

#print axioms Tls.Policy.cleanEnd_requires_closeNotify
#print axioms Tls.Policy.no_write_after_close_start
#print axioms Tls.Policy.terminal_state_absorbing

open Lean Elab Command in
run_cmd do
  let allowed : List Name := [``Classical.choice, ``Quot.sound, ``propext]
  let theoremNames : List Name :=
    [``Tls.Policy.cleanEnd_requires_closeNotify,
     ``Tls.Policy.no_write_after_close_start,
     ``Tls.Policy.terminal_state_absorbing]
  for theoremName in theoremNames do
    let axioms ← Lean.collectAxioms theoremName
    let unexpected := axioms.filter fun ax => !(allowed.contains ax)
    unless unexpected.isEmpty do
      let unexpectedNames := String.intercalate ", " (unexpected.toList.map toString)
      throwError m!"'{theoremName}' depends on axioms outside the allowed set: {unexpectedNames}"

namespace PolicyCheck

/-- Every event the policy distinguishes. -/
def events : List Event :=
  [.closeNotify, .transportEnd, .closeStart, .ciphertextFed, .plaintextRead]

/-- Every event sequence of exactly `length` events. -/
def sequencesOfLength : Nat → List (List Event)
  | 0 => [[]]
  | length + 1 =>
    (sequencesOfLength length).flatMap fun pre => events.map fun event => pre ++ [event]

/-- Every event sequence whose length is zero through four. -/
def allSequences : List (List Event) :=
  (List.range 5).flatMap sequencesOfLength

/-- A stable name for an event, for failure messages. -/
def renderEvent : Event → String
  | .closeNotify => "closeNotify"
  | .transportEnd => "transportEnd"
  | .closeStart => "closeStart"
  | .ciphertextFed => "ciphertextFed"
  | .plaintextRead => "plaintextRead"

/-- A stable name for a state, for failure messages and the class summary. -/
def renderState : State → String
  | .open => "open"
  | .closing => "closing"
  | .cleanEnd => "cleanEnd"
  | .truncated => "truncated"

/-- A sequence rendered as `[event, event, ...]`. -/
def renderSeq (seq : List Event) : String :=
  "[" ++ String.intercalate ", " (seq.map renderEvent) ++ "]"

/-- `writeAdmitted` is decidable through the module's own characterization of it, so the control
tests the production predicate rather than a copied table. -/
instance instDecidableWriteAdmitted (state : State) : Decidable (writeAdmitted state) :=
  decidable_of_iff (state = State.open) (writeAdmitted_iff state).symm

/-- True when some `transportEnd` in `seq` has no `closeNotify` before it. -/
def hasTransportEndBeforeCloseNotify (seq : List Event) : Bool :=
  (List.range seq.length).any fun index =>
    seq[index]? == some Event.transportEnd && !(seq.take index).elem Event.closeNotify

/-- The assertions that are properties of a single sequence: clean-end provenance, write refusal
after a close start, and truncation by a transport end with no earlier close notification. -/
def sequenceFailures (seq : List Event) : List String :=
  let final := run State.open seq
  let cleanEndOk := final != State.cleanEnd || seq.elem Event.closeNotify
  let closeStartOk := !seq.elem Event.closeStart || !decide (writeAdmitted final)
  let truncationOk := !hasTransportEndBeforeCloseNotify seq || final == State.truncated
  (if cleanEndOk then [] else [s!"FAIL clean-end provenance: {renderSeq seq}"]) ++
  (if closeStartOk then [] else [s!"FAIL write refused after close start: {renderSeq seq}"]) ++
  (if truncationOk then [] else
    [s!"FAIL transport end before close notify truncates: {renderSeq seq}"])

/-- Affirmative control for the close-start guard, run once at a concrete trace: the exact detector
`seq.elem Event.closeStart` fires, so the guard is entered and its conclusion is what the run must
satisfy, and the run of `[closeStart]` refuses writes. -/
def closeStartDetectorControl : List (String × Bool) :=
  let seq : List Event := [.closeStart]
  [("the exact detector seq.elem Event.closeStart fires, entering the close-start guard, on [closeStart]",
    seq.elem Event.closeStart),
   ("the run of [closeStart] refuses writes",
    !decide (writeAdmitted (run State.open seq)))]

/-- Affirmative control for the transport-before-close guard: the detector fires at a bare
`transportEnd`, rejects a `transportEnd` that a `closeNotify` precedes, and the run of the bare
`transportEnd` reports `truncated`. The guard therefore both fires and respects event order. -/
def transportEndDetectorControl : List (String × Bool) :=
  let seq : List Event := [.transportEnd]
  [("the transport-before-close detector fires on [transportEnd]",
    hasTransportEndBeforeCloseNotify seq),
   ("the transport-before-close detector rejects [closeNotify, transportEnd]",
    !hasTransportEndBeforeCloseNotify [.closeNotify, .transportEnd]),
   ("the run of [transportEnd] reports truncated",
    run State.open seq == State.truncated)]

/-- The failed assertions of the close-start detector control. -/
def closeStartDetectorControlFailures : List String :=
  closeStartDetectorControl.filterMap fun (name, ok) =>
    if ok then none else some s!"FAIL close-start detector control: {name}"

/-- The failed assertions of the transport-before-close detector control. -/
def transportEndDetectorControlFailures : List String :=
  transportEndDetectorControl.filterMap fun (name, ok) =>
    if ok then none else some s!"FAIL transport-end detector control: {name}"

/-- The number of sequences all lengths together must contain, computed from the event alphabet. -/
def expectedSequenceCount : Nat :=
  (List.range 5).foldl (fun total length => total + events.length ^ length) 0

/-- Each length class holds exactly `events.length ^ length` sequences. -/
def enumerationFailures : List String :=
  (List.range 5).flatMap fun length =>
    if (sequencesOfLength length).length == events.length ^ length then []
    else [s!"FAIL enumeration: expected {events.length ^ length} sequences of length {length}"]

/-- The enumeration is the recorded 781 sequences. -/
def totalFailures : List String :=
  (if allSequences.length == expectedSequenceCount then []
   else [s!"FAIL enumeration: {allSequences.length} sequences, expected {expectedSequenceCount}"]) ++
  (if expectedSequenceCount == 781 then []
   else [s!"FAIL enumeration: expected 781 sequences, computed {expectedSequenceCount}"])

/-- Terminal absorption: both terminal states are fixed by every event. -/
def absorptionFailures : List String :=
  [State.cleanEnd, State.truncated].flatMap fun state =>
    events.flatMap fun event =>
      if step state event == state then []
      else
        [s!"FAIL terminal absorption: {renderState state} changed by {renderEvent event}"]

/-- Affirmative traces, so each policy decision is also exercised directly. -/
def exampleChecks : List (String × Bool) :=
  [("a peer close notification ends the stream cleanly",
    run State.open [.closeNotify] == .cleanEnd),
   ("a transport end without a close notification truncates",
    run State.open [.transportEnd] == .truncated),
   ("a close notification after truncation does not revise it",
    run State.open [.transportEnd, .closeNotify] == .truncated),
   ("a transport end after a clean end does not revise it",
    run State.open [.closeNotify, .transportEnd] == .cleanEnd),
   ("a close start moves the session to closing",
    run State.open [.closeStart] == .closing),
   ("a close start followed by a close notification ends cleanly",
    run State.open [.closeStart, .closeNotify] == .cleanEnd),
   ("data events alone leave the session open",
    run State.open [.ciphertextFed, .plaintextRead] == .open),
   ("a write is admitted while the session is open",
    decide (writeAdmitted State.open)),
   ("a write is refused once closing begins",
    !decide (writeAdmitted State.closing)),
   ("a write is refused after a clean end",
    !decide (writeAdmitted State.cleanEnd)),
   ("a write is refused after a truncation",
    !decide (writeAdmitted State.truncated))]

/-- The failed affirmative traces. -/
def exampleFailures : List String :=
  exampleChecks.filterMap fun (name, ok) =>
    if ok then none else some s!"FAIL example: {name}"

/-- One counter per final-state class. -/
structure ClassCounts where
  openCount : Nat := 0
  closingCount : Nat := 0
  cleanEndCount : Nat := 0
  truncatedCount : Nat := 0

/-- Add one sequence to the class its final state names. -/
def bumpCount (counts : ClassCounts) (state : State) : ClassCounts :=
  match state with
  | .open => { counts with openCount := counts.openCount + 1 }
  | .closing => { counts with closingCount := counts.closingCount + 1 }
  | .cleanEnd => { counts with cleanEndCount := counts.cleanEndCount + 1 }
  | .truncated => { counts with truncatedCount := counts.truncatedCount + 1 }

/-- Final-state class counts over every enumerated sequence. -/
def classCounts : ClassCounts :=
  allSequences.foldl (fun counts seq => bumpCount counts (run State.open seq))
    { openCount := 0, closingCount := 0, cleanEndCount := 0, truncatedCount := 0 }

/-- The class counts account for every enumerated sequence, and there are 781 of them. -/
def countFailures : List String :=
  let total := classCounts.openCount + classCounts.closingCount +
    classCounts.cleanEndCount + classCounts.truncatedCount
  if total == allSequences.length && total == 781 then []
  else [s!"FAIL class counts sum to {total}, expected 781"]

end PolicyCheck

open PolicyCheck

/-- Report the final-state class summary, then every failed assertion; a failure exits nonzero. -/
def main : IO Unit := do
  IO.println s!"open: {classCounts.openCount}"
  IO.println s!"closing: {classCounts.closingCount}"
  IO.println s!"cleanEnd: {classCounts.cleanEndCount}"
  IO.println s!"truncated: {classCounts.truncatedCount}"
  let closeStartControl := closeStartDetectorControlFailures
  if closeStartControl.isEmpty then
    IO.println "PASS close-start detector control: [closeStart] fires seq.elem closeStart, so the close-start guard is entered and the run refuses writes"
  let transportEndControl := transportEndDetectorControlFailures
  if transportEndControl.isEmpty then
    IO.println "PASS transport-end detector control: [transportEnd] fires the transport-before-close detector and the run reports truncated"
  let failures :=
    closeStartControl ++ transportEndControl ++
    allSequences.flatMap sequenceFailures ++ absorptionFailures ++ exampleFailures ++
    enumerationFailures ++ totalFailures ++ countFailures
  unless failures.isEmpty do
    for failure in failures do
      IO.println failure
    IO.Process.exit 1
