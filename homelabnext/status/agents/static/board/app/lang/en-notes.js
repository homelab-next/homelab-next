// The words of the switches in English.
'use strict';
Object.assign(WV.words.en, {
  'docs.try': 'To try by hand',
  'notes.about.spec': 'Fixed means: you decided it, and agents keep to it. Open means: the desk asks you before the wave that builds it starts. Only you can switch.',
  'notes.about.open': 'What stands under “Next wave” is what the desk suggests when it plans the next one.',
  'notes.about.try': 'What you should try yourself after a wave. What does not work stands among the open points for the next wave, with your words.',
  'notes.about.rules': 'Agents only keep to rules that are in force. Proposals gather here until you accept them.',
  'notes.about.wave': 'This wave has not started; until then its lanes can be switched. You start it in the chat, there is no button for it here.',
  'notes.today': 'These are the files of today, not those of the replay. A click changes today’s files.',
  'notes.wrong': 'These entries have a form that the page cannot read:',
  'notes.not_read': 'The switches cannot be shown.', 'notes.old': 'What stands here may be out of date.',
  'notes.why_file': 'Nothing can be changed here, because one of these files cannot be read or written.',
  'notes.waits': '{n} waiting for you', 'notes.waits.one': '1 waiting for you',

  // What became of a click.
  'notes.not_saved': 'Not saved: {what}', 'notes.unsure': 'It is not certain that this was saved: {what}',
  'notes.stale': 'Somebody changed this entry in the meantime. Here is how it stands now; look at it and click again.',
  'notes.reworded': 'What you typed was meant for another wording, which has changed in the meantime: {text}',
  'notes.lost': 'You had typed this for an entry that is no longer there: {text}', 'notes.lost.drop': 'Throw away',

  // The owner's words.
  'notes.answer.given': 'Your answer: {text}', 'notes.answer.field': 'Your answer', 'notes.change': 'change', 'notes.clear': 'take back',
  'notes.instead.given': 'Your words: {text}', 'notes.instead.field': 'What happens instead?',

  // The specification.
  'notes.filter': 'What is shown', 'notes.filter.all': 'All', 'notes.filter.fixed': 'Fixed', 'notes.filter.open': 'Open',
  'notes.filter.unbuilt': 'Not built yet', 'notes.nothing_left': 'Nothing is left here.',
  'notes.fixed': 'Fixed', 'notes.open': 'Open', 'notes.fixed_or_open': '{id}: fixed or open', 'notes.built': 'built', 'notes.in_work': 'in work, wave {wave}',
  'notes.not_built': 'not built yet', 'notes.unconfirmed': 'a proposal that you have not confirmed', 'notes.answer_first': 'answer it, then it is fixed',

  // What is open, and what to try.
  'notes.waiting': 'Waiting for you', 'notes.next': 'For the next wave', 'notes.later': 'Later', 'notes.when': 'When: {text}',
  'notes.group.next': 'Next wave', 'notes.group.later': 'Later', 'notes.failed_try': 'You tried it, and it does not work',
  'notes.nothing_to_try': 'There is nothing to try at the moment.', 'notes.tried_of': '{done} of {all} tried', 'notes.tried': 'tried on {date}',
  'notes.result': 'Result: {text}', 'notes.state.new': 'not tried yet', 'notes.state.works': 'Works', 'notes.state.fails': 'Does not work',

  // The build rules.
  'notes.rules.proposed': 'Proposals', 'notes.rules.hold': 'In force', 'notes.rule': 'Rule: {text}', 'notes.rule.proposed': 'Proposal', 'notes.rule.holds': 'In force',
  'notes.rules.running': 'Wave {wave} has started and is not merged yet. Its rules are fixed: what you switch here holds from the next wave on.',
  'notes.rule.was': 'was rule {number} and gets this number back',

  // The wave that runs, and the one that has not started.
  'notes.wave.runs': 'running', 'notes.wave.waits': 'waiting', 'notes.lane.show': 'Show the task', 'notes.lane.hide': 'Hide the task',
  'notes.lane.in': 'In', 'notes.lane.out': 'Out', 'notes.lane.after': 'builds on {id}', 'notes.lane.stuck': 'builds on {id}: take in {id} first',
  'notes.lane.spec': 'points of the specification: {ids}', 'notes.agents': '{least} to {most} agents',
  'notes.size.never': 'not with this number of lanes: {sizes}', 'notes.wave.no_lane': 'Without a lane there is no wave.',
  'notes.wave.blocked': 'This wave cannot start yet.', 'notes.wave.open': '{n} points of the specification are still open:',
  'notes.wave.open.one': 'One point of the specification is still open:', 'notes.wave.to_open': 'To the open points',
  'notes.wave.ready': 'All points of this wave are fixed.', 'notes.wave.no_points': 'Nothing keeps this wave from starting. It names no point of the specification.',

  // The owner's changes.
  'notes.changes': 'Your changes', 'notes.changes.about': 'The viewer writes them into the file at once. The desk reads them when it plans the next time, and commits them.',
  'notes.changes.none': 'None yet.', 'notes.undo': 'Take back', 'notes.undo.of': 'Take back: {text}',
  'notes.undo.hidden': 'A part of the old text is hidden here, so this page cannot bring it back. It is still in the last commit; ask the desk for it.', 'notes.nothing': 'nothing',
});
