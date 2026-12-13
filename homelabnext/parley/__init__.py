# SPDX-License-Identifier: Apache-2.0
"""PARLEY, a read-only push-to-talk voice agent (ADR-0059), step 2: the core without audio.

What is here is everything between a typed question and a bounded plain answer:

* :mod:`.settings`: the settings file (unknown keys refused; ``tts.service`` and ``tts.voice``
  reserved for the speech interface of a later step, nothing is spoken here);
* :mod:`.mcp_client`: the one interface to a read-only MCP server (``McpClient``) and its
  standard-library implementation, so a later swap for another client is one file;
* :mod:`.llm`: the OpenAI-compatible model client (``POST /v1/chat/completions`` with ``tools``,
  streamed or not), the engine named by two settings (``llm.service``, ``llm.model``);
* :mod:`.dispatch`: ``Dispatcher.dispatch``, the one place a tool call of the model goes through;
* :mod:`.record`: the closed tool-call record, one per call, names and numbers only;
* :mod:`.reducers`: the reducer table (a tool needs a reducer before it can be granted);
* :mod:`.agent`: one turn: question, model rounds, tool calls, answer;
* :mod:`.page`: the loopback page that takes a typed question.

``hnx parley --config FILE [--check]`` (:mod:`.cli`) starts it.
"""
