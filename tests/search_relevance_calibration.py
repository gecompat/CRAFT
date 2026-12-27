"""Reproduce the two local synthetic relevance checks with the pinned E5 model."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import numpy as np
from craft_app.__main__ import MODEL
from craft_app.search import _MIN_SEMANTIC_COSINE
from craft_shared.embeddings import Embedder


CALIBRATION = [
    ("Wie macht man bei langen PDF-Dateien die Erkennung von Schrift in Bildern?",
     "Dateien mit eingescannten Druckseiten lassen sich mithilfe einer optischen Texterkennung durchsuchen."),
    ("Welches Mittel hilft beim Entfernen von Eis auf einer Treppe?",
     "Das sichere Streuen von Salz oder Splitt verhindert winterliche Rutschunfälle auf Stufen."),
    ("Was kann verhindern, dass Leser auf ein vertrauliches Dokument zugreifen?",
     "Die Zugriffskontrolle blendet private Dateien für Benutzer ohne passende Berechtigung aus."),
    ("Kann ich nach einem Programmabsturz beim Einlesen weiterarbeiten?",
     "Zwischenstände ermöglichen nach einem unerwarteten Prozessende die Wiederaufnahme einer Dokumentverarbeitung."),
    ("How do I keep my step ladder from sliding?",
     "A non-slip mat and rubber feet secure a portable set of steps on a smooth floor."),
    ("Where can new employees learn their work safety procedures?",
     "The orientation course for incoming staff teaches mandatory accident prevention rules."),
    ("How can I hide files granted to an external partner?",
     "Revoke a collaborator's permission to remove the source from their accessible search results."),
    ("Wieso beginnt die Suche schnell, wenn viele Daten vorhanden sind?",
     "Ein vorberechneter Dokumentindex beschleunigt das Auffinden von Informationen in großen Beständen."),
    ("How should I verify the digitally signed installer?",
     "Check the publisher signature before trusting the software installation package."),
    ("Muss ich meine Angaben für Reisen außerhalb der EU vorlegen?",
     "Bei der Einreise in Nicht-EU-Staaten wird in der Regel der Reisepass kontrolliert."),
    ("What soil conditions suit carrots?",
     "The seedlings thrive in light, deep ground with good drainage."),
    ("Wie erneuere ich mein Kennwort ohne bisheriges Passwort?",
     "Mittels eines Wiederherstellungscodes kann der Zugang auch ohne die alten Anmeldedaten erneut eingerichtet werden."),
]
CALIBRATION_OTHER = [
    "Zitronenkuchen", "Fahrradkette", "Saturnmonde", "Baukostenindex", "Bienenkönigin", "Klavierstimmer", "Mülltrennung",
    "ocean salinity", "wedding toast", "motorcycle carburetor", "cast iron frying pan", "quantum entanglement", "zzzxqvk991q",
]

CHECK = [
    ("Wie verhindere ich weitere Schäden, wenn ein Rohr geborsten ist?",
     "Drehen Sie bei einem Wasserrohrbruch sofort den Haupthahn zu und schalten Sie gefährdete Stromkreise ab."),
    ("Where do I throw out a drained cell?",
     "Used batteries belong in designated collection bins at retail stores or municipal recycling centers."),
    ("Wer kann im Vertretungsfall eine Bestellung abzeichnen?",
     "Bei Abwesenheit des Einkaufsleiters genehmigt die hinterlegte Stellvertretung den Auftrag."),
    ("Will a different browser let me see a withdrawn source?",
     "Revoked access affects every device. Documents drop out of search as soon as the permission is removed."),
    ("Wie spiele ich eine neue Softwareversion sicher auf?",
     "Vor einer Aktualisierung prüft das Installationsprogramm das Paket und hält die vorige Auslieferung für die Wiederherstellung bereit."),
    ("Can I find words inside a scanned page?",
     "Optical character recognition converts letters in images into searchable text."),
    ("Was hilft bei flackernder Beleuchtung im Gebäude?",
     "Ein defektes Vorschaltgerät oder eine lose Verbindung sollte von einer Elektrofachkraft geprüft werden."),
    ("How do I restore website access after losing my phone?",
     "Sign in with a one-time backup code, then enroll a replacement authenticator."),
]
CHECK_OTHER = [
    "telescope mirror cleaning", "how do sea turtles breathe?", "kitchen scale calibration",
    "Kaiserkrone pflanzen", "Druckfestigkeit von Granit", "Fischschuppen",
    "nebelhornbaer717", "planetarischer Nebel", "violin bow tension", "Rhabarberkompott",
    "Kann man Dreiecke anhand ihrer Winkel unterscheiden?", "How does forest soil retain moisture?"
]


def evaluate(model, profile, pairs, other):
    queries, passages = zip(*pairs)
    query_vectors = np.asarray(model.encode([*queries, *other], profile, query=True))
    passage_vectors = np.asarray(model.encode(list(passages), profile))
    scores = query_vectors @ passage_vectors.T
    count = len(pairs)
    paired = scores[:count]
    accepted = paired >= _MIN_SEMANTIC_COSINE
    other_accepted = scores[count:] >= _MIN_SEMANTIC_COSINE
    return {
        "paraphrases": [int(np.trace(accepted)), count],
        "crossed_pairs": [int(accepted.sum() - np.trace(accepted)), count * (count - 1)],
        "unrelated_pairs": [int(other_accepted.sum()), int(other_accepted.size)],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path, help="directory with the verified E5 model and tokenizer")
    args = parser.parse_args()
    for name, expected in MODEL.items():
        digest = sha256()
        with (args.model / name).open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        if digest.hexdigest() != expected:
            raise ValueError("Unexpected local model artifact")
    model = Embedder(args.model)
    outcomes = {
        profile: {"calibration": evaluate(model, profile, CALIBRATION, CALIBRATION_OTHER),
                  "independent": evaluate(model, profile, CHECK, CHECK_OTHER)}
        for profile in ("A", "B")
    }
    print(json.dumps(outcomes))
    if outcomes["A"] != outcomes["B"]:
        raise RuntimeError("The coordinate reversal changed the relevance decisions")
    if outcomes["A"]["independent"]["unrelated_pairs"][0] != 0:
        raise RuntimeError("A clearly unrelated query returned a hit")
    if outcomes["A"]["independent"]["paraphrases"][0] < 6:
        raise RuntimeError("Too many independent paraphrases were rejected")


if __name__ == "__main__":
    main()
