# SPDX-License-Identifier: Apache-2.0
"""PARLEY, a read-only push-to-talk voice agent (ADR-0059), steps 2 to 4: the core, the reducers, the speech gate, the delivery of details, speech and push-to-talk.

What is here is everything between a typed question and a bounded plain answer:

* :mod:`.settings`: the settings file (unknown keys refused; ``tts``, ``stt`` and ``talk``);
* :mod:`.mcp_client`: the one interface to a read-only MCP server (``McpClient``) and its
  standard-library implementation, so a later swap for another client is one file;
* :mod:`.llm`: the OpenAI-compatible model client (``POST /v1/chat/completions`` with ``tools``,
  streamed or not), the engine named by two settings (``llm.service``, ``llm.model``);
* :mod:`.dispatch`: ``Dispatcher.dispatch``, the one place a tool call of the model goes through;
* :mod:`.record`: the closed tool-call record, one per call, names and numbers only;
* :mod:`.reducers`: a reducer per granted tool (what the model is told, never an indicator);
* :mod:`.indicators`: what must not be spoken, found one way for reducers, gate and delivery;
* :mod:`.gate`: the speech gate and the one interface text-to-speech sits behind;
* :mod:`.delivery`: the details to the page and through the broker's notify.post, defanged;
* :mod:`.agent`: one turn: question, model rounds, tool calls, answer;
* :mod:`.page`: the loopback page: a typed question, and push-to-talk over ``/ws``;
* :mod:`.talk`: the talk window, barge-in, ``max_talk_s``, ``idle_close_s`` and the empty press, as
  plain code a transport calls (:mod:`.ws` is the standard-library WebSocket it travels on);
* :mod:`.speech` and :mod:`.audio`: the lab's speech service by registry row, sentence by sentence
  with a pause, the speed setting as a time stretch; :mod:`.stt`: the speech-to-text interface;
  :mod:`.cancel`: a turn's cancel switch.

``hnx parley --config FILE [--check]`` (:mod:`.cli`) starts it.
"""
