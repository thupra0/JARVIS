\# JARVIS - Project Decisions



\## 1. Emergency Controls



JARVIS has two separate emergency controls:

\- FREEZE

\- DISENGAGE



Neither control can be overridden by an AI model.



\## 2. FREEZE



When FREEZE is activated:

\- Stop automation immediately.

\- Cancel queued actions.

\- Block new computer actions.

\- Keep conversation available.

\- Keep the microphone available.

\- Preserve logs and configuration.



Resuming from FROZEN requires explicit human authorization.



\## 3. DISENGAGE



When DISENGAGE is activated:

\- Block new automation immediately.

\- Cancel queued tasks.

\- Stop background workers.

\- Disconnect AI sessions.

\- Stop microphone and voice activation.

\- Release resources.

\- Preserve logs and configuration.



\## 4. DISENGAGING Recovery



DISENGAGING is the shutdown-in-progress state.



Before shutdown completes, cancellation is permitted only when:

1\. The Guardian independently verifies the user's PIN or password.

2\. The user performs a separate confirmation action.

3\. The Guardian authorizes the transition back to RUNNING.



Authentication and confirmation must be separate requirements.



AI models cannot authorize recovery.



\## 5. DISENGAGED



DISENGAGED is a terminal state for the current runtime.



Recovery requires:

\- Manual JARVIS restart.

\- Successful authentication.



No ordinary runtime transition out of DISENGAGED is permitted.



\## 6. Guardian Authority



The Guardian independently enforces emergency controls, authentication and state transitions.



Core, Executor and external AI models cannot bypass or override Guardian decisions.



\## 7. Final Authority



The human project owner makes all final project decisions.



These decisions must be respected by ChatGPT, Claude and Gemini during development.

