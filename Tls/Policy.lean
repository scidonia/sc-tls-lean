module

/-!
The close and end-of-stream policy for a TLS stream: what a peer close, a transport end, and a
local close start mean for the session that owns the stream.

The policy is a pure state machine. A peer `close_notify` ends the stream cleanly; a transport end
that arrives before any `close_notify` truncates it; a close start moves the session from `open` to
`closing`; and ciphertext or plaintext events leave the lifecycle where it is. `cleanEnd` and
`truncated` are terminal, so later input cannot revise what the end of the stream meant, and a write
is admitted only while the session is `open`.

Only the lifecycle is tracked, not ciphertext or plaintext contents. There is no peer, no I/O, and
no runtime in this module, so a session that owns its own socket can import it.
-/

public section

namespace Tls.Policy

/-- An event the stream policy observes: the peer's authenticated close notification, the transport
ending, a local close beginning, ciphertext arriving from the transport, or plaintext being read by
the application. -/
inductive Event where
  | closeNotify
  | transportEnd
  | closeStart
  | ciphertextFed
  | plaintextRead
  deriving DecidableEq, Repr

/-- The lifecycle state of a stream. `cleanEnd` records a peer `close_notify`; `truncated` records a
transport end observed without one. -/
inductive State where
  | open
  | closing
  | cleanEnd
  | truncated
  deriving DecidableEq, Repr

/-- The two states that no later event leaves: a clean close and a truncation. -/
def isTerminal : State → Prop
  | .cleanEnd => True
  | .truncated => True
  | .open => False
  | .closing => False

/-- One lifecycle transition. `cleanEnd` and `truncated` absorb every event. Otherwise a peer close
notification ends the stream cleanly, a transport end truncates it, a close start begins closing, and
data events leave the state alone. -/
def step : State → Event → State
  | .cleanEnd, _ => .cleanEnd
  | .truncated, _ => .truncated
  | .open, .closeNotify => .cleanEnd
  | .open, .transportEnd => .truncated
  | .open, .closeStart => .closing
  | .open, .ciphertextFed => .open
  | .open, .plaintextRead => .open
  | .closing, .closeNotify => .cleanEnd
  | .closing, .transportEnd => .truncated
  | .closing, .closeStart => .closing
  | .closing, .ciphertextFed => .closing
  | .closing, .plaintextRead => .closing

/-- Run a whole event sequence from a lifecycle state. -/
def run (state : State) : List Event → State
  | [] => state
  | event :: events => run (step state event) events

/-- A write is admitted only while the stream is open. A closing session and either terminal state
refuse further application writes. -/
def writeAdmitted : State → Prop
  | .open => True
  | .closing => False
  | .cleanEnd => False
  | .truncated => False

/-- A terminal state is fixed by `step`, so no later event revises either result. -/
theorem step_terminal {state : State} (terminal : isTerminal state) (event : Event) :
    step state event = state := by
  cases state
  · cases terminal
  · cases terminal
  · rfl
  · rfl

/-- A sequence reaches `cleanEnd` only from `cleanEnd` itself or through a peer close notification.
This is the provenance fact behind the clean-end invariant: a transport end truncates instead. -/
theorem run_cleanEnd_provenance (state : State) (events : List Event)
    (h : run state events = State.cleanEnd) :
    state = State.cleanEnd ∨ Event.closeNotify ∈ events := by
  induction events generalizing state with
  | nil => exact Or.inl h
  | cons event events ih =>
    rcases ih (step state event) h with hstate | hmem
    · cases state
      · cases event
        · exact Or.inr (List.Mem.head events)
        · exact absurd hstate (by decide)
        · exact absurd hstate (by decide)
        · exact absurd hstate (by decide)
        · exact absurd hstate (by decide)
      · cases event
        · exact Or.inr (List.Mem.head events)
        · exact absurd hstate (by decide)
        · exact absurd hstate (by decide)
        · exact absurd hstate (by decide)
        · exact absurd hstate (by decide)
      · exact Or.inl rfl
      · exact absurd hstate (by
          show State.truncated ≠ State.cleanEnd
          intro heq
          cases heq)
    · exact Or.inr (List.Mem.tail event hmem)

/-- A clean end requires the peer's close notification: a bare transport end cannot produce one. -/
theorem cleanEnd_requires_closeNotify (events : List Event)
    (h : run State.open events = State.cleanEnd) :
    Event.closeNotify ∈ events := by
  rcases run_cleanEnd_provenance State.open events h with hstate | hmem
  · exact absurd hstate (by decide)
  · exact hmem

/-- No transition returns to `open` once the stream has left it. -/
theorem step_not_open {state : State} (h : state ≠ State.open) (event : Event) :
    step state event ≠ State.open := by
  cases state
  · exact absurd rfl h
  · cases event <;> decide
  · show State.cleanEnd ≠ State.open
    intro heq
    cases heq
  · show State.truncated ≠ State.open
    intro heq
    cases heq

/-- No event sequence returns to `open` from a state that has already left it. -/
theorem run_not_open {state : State} (h : state ≠ State.open) (events : List Event) :
    run state events ≠ State.open := by
  induction events generalizing state with
  | nil => exact h
  | cons event events ih => exact ih (step_not_open h event)

/-- A close start leaves no state from which writes are admitted: from `open` it begins closing, and
from any other state the stream stays away from `open`. -/
theorem step_closeStart_not_open (state : State) : step state Event.closeStart ≠ State.open := by
  cases state <;> decide

/-- Once a close start has been observed, no later event sequence returns to `open`. -/
theorem run_closeStart_not_open (state : State) (events : List Event)
    (h : Event.closeStart ∈ events) :
    run state events ≠ State.open := by
  induction events generalizing state with
  | nil => nomatch h
  | cons event events ih =>
    cases h with
    | head => exact run_not_open (step_closeStart_not_open state) events
    | tail b hmem => exact ih (step state event) hmem

/-- A write is admitted only in the open state. -/
theorem writeAdmitted_open {state : State} (h : writeAdmitted state) : state = State.open := by
  cases state
  · rfl
  · exact False.elim h
  · exact False.elim h
  · exact False.elim h

/-- A write is admitted exactly in the open state. -/
theorem writeAdmitted_iff (state : State) : writeAdmitted state ↔ state = State.open := by
  cases state
  · exact Iff.intro (fun _ => rfl) (fun _ => trivial)
  · exact Iff.intro (fun h => False.elim h) (fun h => by cases h)
  · exact Iff.intro (fun h => False.elim h) (fun h => by cases h)
  · exact Iff.intro (fun h => False.elim h) (fun h => by cases h)

/-- A close start disables writes: from that point on the session is closing, or it has reached a
terminal state, and neither admits a write. -/
theorem no_write_after_close_start (events : List Event)
    (h : Event.closeStart ∈ events) :
    ¬ writeAdmitted (run State.open events) := by
  intro hw
  exact run_closeStart_not_open State.open events h (writeAdmitted_open hw)

/-- A clean end or a truncation absorbs every event, so it cannot be undone or reclassified. -/
theorem terminal_state_absorbing (state : State)
    (terminal : isTerminal state) (event : Event) :
    step state event = state :=
  step_terminal terminal event

/-! ## Instances of each theorem's hypotheses

The statements below instantiate the hypotheses at concrete sequences, so each invariant is shown to
apply to a reachable trace rather than to nothing. -/

/-- A peer close notification reaches the clean end, satisfying the clean-end hypothesis. -/
example : run State.open [Event.closeNotify] = State.cleanEnd := rfl

/-- The clean-end invariant applies to that trace and yields the close notification. -/
example : Event.closeNotify ∈ [Event.closeNotify] :=
  cleanEnd_requires_closeNotify [Event.closeNotify] rfl

/-- A close start satisfies the write invariant's hypothesis at a concrete trace. -/
example : ¬ writeAdmitted (run State.open [Event.closeStart]) :=
  no_write_after_close_start [Event.closeStart] List.mem_cons_self

/-- A peer close notification reaches a terminal state. -/
example : isTerminal (run State.open [Event.closeNotify]) := True.intro

/-- A transport end without a close notification reaches the other terminal state. -/
example : isTerminal (run State.open [Event.transportEnd]) := by trivial

/-- The absorbed state reached by a clean end stays the clean end. -/
example :
    step (run State.open [Event.closeNotify]) Event.plaintextRead
      = run State.open [Event.closeNotify] :=
  terminal_state_absorbing (run State.open [Event.closeNotify]) True.intro
    Event.plaintextRead

/-- The truncated state stays truncated even when a local close start follows. -/
example :
    step (run State.open [Event.transportEnd]) Event.closeStart
      = run State.open [Event.transportEnd] :=
  terminal_state_absorbing (run State.open [Event.transportEnd]) True.intro
    Event.closeStart

end Tls.Policy
