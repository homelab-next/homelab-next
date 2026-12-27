// The words of the switches in German.
'use strict';
Object.assign(WV.words.de, {
  'docs.try': 'Dein Test',
  'notes.about.spec': 'Fest heißt: von dir entschieden, Agenten halten sich daran. Offen heißt: Der Leitstand fragt dich, bevor die Welle dazu startet. Umschalten kannst nur du.',
  'notes.about.open': 'Was auf „Nächste Welle“ steht, nimmt der Leitstand beim nächsten Planen als Vorschlag.',
  'notes.about.try': 'Was du nach einer Welle selbst ausprobieren solltest. Was nicht geht, steht mit deinem Satz bei den offenen Punkten für die nächste Welle.',
  'notes.about.rules': 'Agenten halten sich nur an Regeln, die gelten. Vorschläge sammeln sich hier, bis du sie freischaltest.',
  'notes.about.wave': 'Diese Welle ist noch nicht gestartet, so lange lassen sich ihre Spuren umschalten. Den Start gibst du im Chat, hier gibt es keinen Knopf dafür.',
  'notes.today': 'Das sind die Dateien von heute, nicht die der Wiedergabe. Ein Klick ändert die von heute.',
  'notes.wrong': 'Diese Einträge haben eine Form, die sich hier nicht lesen lässt:',
  'notes.not_read': 'Die Schalter lassen sich nicht zeigen.', 'notes.old': 'Was hier steht, ist vielleicht nicht mehr der neueste Stand.',
  'notes.why_file': 'Hier lässt sich nichts ändern, weil sich eine dieser Dateien nicht lesen oder nicht beschreiben lässt.',
  'notes.waits': '{n} warten auf dich', 'notes.waits.one': '1 wartet auf dich',

  // What became of a click.
  'notes.not_saved': 'Nicht gespeichert: {what}', 'notes.unsure': 'Es ist nicht sicher, ob das gespeichert wurde: {what}',
  'notes.stale': 'Jemand hat diesen Eintrag inzwischen geändert. Hier steht er, wie er jetzt ist; sieh ihn dir an und klick noch einmal.',
  'notes.reworded': 'Was du getippt hast, war für einen anderen Wortlaut gedacht, der inzwischen geändert wurde: {text}',
  'notes.lost': 'Das hattest du zu einem Eintrag geschrieben, den es nicht mehr gibt: {text}', 'notes.lost.drop': 'Verwerfen',

  // The owner's words.
  'notes.answer.given': 'Deine Antwort: {text}', 'notes.answer.field': 'Deine Antwort', 'notes.change': 'ändern', 'notes.clear': 'zurücknehmen',
  'notes.instead.given': 'Dein Satz dazu: {text}', 'notes.instead.field': 'Was passiert stattdessen?',

  // The specification.
  'notes.filter': 'Was gezeigt wird', 'notes.filter.all': 'Alles', 'notes.filter.fixed': 'Fest', 'notes.filter.open': 'Offen',
  'notes.filter.unbuilt': 'Noch nicht gebaut', 'notes.nothing_left': 'Hier ist nichts mehr übrig.',
  'notes.fixed': 'Fest', 'notes.open': 'Offen', 'notes.fixed_or_open': '{id}: fest oder offen', 'notes.built': 'gebaut', 'notes.in_work': 'in Arbeit, Welle {wave}',
  'notes.not_built': 'noch nicht gebaut', 'notes.unconfirmed': 'Vorschlag, von dir noch nicht bestätigt', 'notes.answer_first': 'erst beantworten, dann ist es fest',

  // What is open, and what to try.
  'notes.waiting': 'Wartet auf dich', 'notes.next': 'Für die nächste Welle', 'notes.later': 'Später', 'notes.when': 'Wann: {text}',
  'notes.group.next': 'Nächste Welle', 'notes.group.later': 'Später', 'notes.failed_try': 'Von dir ausprobiert: geht nicht',
  'notes.nothing_to_try': 'Gerade gibt es nichts auszuprobieren.', 'notes.tried_of': '{done} von {all} ausprobiert', 'notes.tried': 'ausprobiert am {date}',
  'notes.result': 'Ergebnis: {text}', 'notes.state.new': 'noch nicht ausprobiert', 'notes.state.works': 'Geht', 'notes.state.fails': 'Geht nicht',

  // The build rules.
  'notes.rules.proposed': 'Vorschläge', 'notes.rules.hold': 'Gelten', 'notes.rule': 'Regel: {text}', 'notes.rule.proposed': 'Vorschlag', 'notes.rule.holds': 'Gilt',
  'notes.rules.running': 'Welle {wave} ist gestartet und noch nicht übernommen. Ihre Regeln stehen fest: Was du hier umschaltest, gilt ab der nächsten Welle.',
  'notes.rule.was': 'war Regel {number} und bekommt diese Nummer wieder',

  // The wave that runs, and the one that has not started.
  'notes.wave.runs': 'läuft', 'notes.wave.waits': 'wartet', 'notes.lane.show': 'Aufgabe zeigen', 'notes.lane.hide': 'Aufgabe verbergen',
  'notes.lane.in': 'Dabei', 'notes.lane.out': 'Nicht dabei', 'notes.lane.after': 'baut auf {id} auf', 'notes.lane.stuck': 'baut auf {id} auf: erst {id} dazunehmen',
  'notes.lane.spec': 'Punkte der Spezifikation: {ids}', 'notes.agents': '{least} bis {most} Agenten',
  'notes.size.never': 'nicht mit so vielen Spuren: {sizes}', 'notes.wave.no_lane': 'Ohne Spur gibt es keine Welle.',
  'notes.wave.blocked': 'Diese Welle kann noch nicht starten.', 'notes.wave.open': '{n} Punkte der Spezifikation sind noch offen:',
  'notes.wave.open.one': 'Ein Punkt der Spezifikation ist noch offen:', 'notes.wave.to_open': 'Zu den offenen Punkten',
  'notes.wave.ready': 'Alle Punkte dieser Welle sind fest.', 'notes.wave.no_points': 'Nichts hält diese Welle auf. Sie nennt keinen Punkt der Spezifikation.',

  // The owner's changes.
  'notes.changes': 'Deine Änderungen', 'notes.changes.about': 'Der Viewer schreibt sie sofort in die Datei. Der Leitstand liest sie beim nächsten Planen und speichert sie in Git.',
  'notes.changes.none': 'Noch keine.', 'notes.undo': 'Zurücknehmen', 'notes.undo.of': 'Zurücknehmen: {text}',
  'notes.undo.hidden': 'Ein Teil des alten Textes wird hier nicht gezeigt, deshalb lässt er sich hier nicht zurückholen. Er steht noch im letzten Commit; frag den Leitstand danach.', 'notes.nothing': 'nichts',
});
