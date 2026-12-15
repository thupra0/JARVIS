# Core conversation contract

## Scope

This is a provider-neutral in-memory text conversation foundation. It implements the Core backlog item to define a conversation/provider interface without selecting a hosted or local model. No provider SDK, credentials, network request, audio device, transcript persistence, or background service is included.

## Message and provider boundary

- The transcript contains only immutable user and assistant text messages.
- System instructions are not stored as conversation history. A future provider adapter may supply separately reviewed instructions.
- The provider receives an immutable tuple of messages and returns one plain-text response. Tool calls, Executor requests, action descriptors, authorization claims, and Guardian state transitions are outside this interface.
- The interface does not treat model output or user text as authority. Any future action request must be routed separately through the approved Guardian-to-Executor boundary.

## Bounds and lifecycle

The initial provider port is synchronous. Defaults are 21 context messages, 32,000 Python characters across message content, and 8,000 Python characters each for user input and provider output. Hard ceilings are 101 context messages, 64,000 context characters, and 16,000 characters for each user input and provider response. Settings above any hard ceiling are rejected at construction. These are character-count limits, not byte or token estimates. Only complete oldest user/assistant turns are removed when the message or character budget is reached. Invalid settings fail at construction.

Conversation state stays in memory and can be cleared. A turn is committed only after the provider returns valid nonblank text within its configured output limit. Provider exceptions and malformed output leave the prior transcript unchanged. Provider exception text is not copied into the Core error message.

Concurrent turns are serialized so each provider request observes the committed result of the preceding turn. Clearing history waits for an active turn to finish; it cannot retract content already sent by a future provider adapter.

## Not selected or implemented

No AI provider, API key, budget policy, remote-processing rule, local-model footprint, voice-recognition engine, speech synthesizer, persistent memory, or Core process identity is selected here. Provider and privacy choices remain subject to the project’s ₹0 budget and applicable owner review. A future adapter must enforce its own network timeout, cancellation, rate/budget ceiling, privacy policy, error redaction, and provider-specific output handling.
