# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""1.6.21 · Etiquetas da linha do tempo, assinatura recolhida e tempo opcional."""

import unittest

from ticket_timeline import (
    TIMELINE_KIND_LABELS,
    activity_time_fields,
    activity_time_label,
    filter_timeline,
    format_elapsed,
    split_signature,
    timeline_kind,
    timeline_visibility,
)


class TimelineKindTests(unittest.TestCase):
    def test_labels_are_portuguese(self):
        self.assertEqual(TIMELINE_KIND_LABELS, {"client": "Enviado ao cliente", "recv": "Recebido", "internal": "Interno", "system": "Sistema"})

    def test_reply_sent_events_go_to_client(self):
        for event_type in ("Resposta por e-mail enviada", "Tentativa de resposta por e-mail", "Falha no envio da resposta por e-mail", "Aviso ao cliente enviado"):
            self.assertEqual(timeline_kind({"event_type": event_type, "category": "comment"}), "client", event_type)

    def test_reply_attachments_go_to_client(self):
        self.assertEqual(timeline_kind({"event_type": "Anexo enviado com resposta", "category": "attachment"}), "client")
        self.assertEqual(timeline_kind({"event_type": "Anexo interno adicionado", "category": "attachment"}), "internal")

    def test_received_events(self):
        for event_type in ("Comentário recebido por e-mail", "E-mail recebido — abertura do chamado", "Comentário recebido por e-mail — abertura do chamado"):
            self.assertEqual(timeline_kind({"event_type": event_type, "category": "comment"}), "recv", event_type)

    def test_internal_notes_and_activities(self):
        self.assertEqual(timeline_kind({"event_type": "Comentário", "category": "comment"}), "internal")
        self.assertEqual(timeline_kind({"event_type": "Atividade do chamado", "category": "activity"}), "internal")
        self.assertEqual(timeline_kind({"event_type": "Atividade registrada", "category": "activity"}), "internal")

    def test_status_changes_are_system(self):
        for event_type in ("Mudança de status", "Prioridade", "Responsável", "Classificação", "Arquivamento"):
            self.assertEqual(timeline_kind({"event_type": event_type, "category": "system"}), "system", event_type)

    def test_timeline_visibility_from_history_columns(self):
        self.assertEqual(timeline_visibility("comment", "Comentário recebido por e-mail"), "recv")
        self.assertEqual(timeline_visibility("activity", "Atividade do chamado"), "internal")
        self.assertEqual(timeline_visibility("system", "Classificação"), "system")
        self.assertEqual(timeline_visibility(None, "Resposta ao cliente"), "client")

    def test_filter_timeline_adds_kind_and_filters(self):
        events = [
            {"event_type": "Resposta por e-mail enviada", "category": "comment"},
            {"event_type": "Comentário recebido por e-mail", "category": "comment"},
            {"event_type": "Comentário", "category": "comment"},
        ]
        result = filter_timeline(events, ["client", "internal"])
        self.assertEqual([item["kind"] for item in result], ["client", "internal"])
        self.assertEqual(len(filter_timeline(events)), 3)
        self.assertEqual(len(filter_timeline(events, [])), 3)


class SplitSignatureTests(unittest.TestCase):
    def test_separator_line(self):
        body = "Bom dia, o servidor precisa reiniciar hoje às 18h.\nPor favor confirmem.\n--\nMaria Souza\nAnalista"
        visible, signature = split_signature(body)
        self.assertTrue(visible.startswith("Bom dia"))
        self.assertTrue(signature.startswith("--"))
        self.assertIn("Analista", signature)

    def test_closing_greeting(self):
        body = "Segue o relatório de ontem, sem erros relevantes.\n\nAtenciosamente,\nCarlos Lima\nSuporte TI"
        visible, signature = split_signature(body)
        self.assertNotIn("Suporte TI", visible)
        self.assertIn("Atenciosamente", signature)

    def test_english_regards_and_device_footer(self):
        body = "Todos os testes passaram no ambiente de homologação sem alertas.\nObrigado pela parceria, seguem os anexos.\nRegards,\nJohn Smith\nTI"
        self.assertEqual(split_signature(body)[1].splitlines()[0], "Regards,")
        device = "O backup do servidor terminou com sucesso às 3h sem erros.\n\nEnviado do meu iPhone"
        self.assertEqual(split_signature(device)[1], "Enviado do meu iPhone")

    def test_short_message_is_never_split(self):
        self.assertEqual(split_signature("Ok, obrigado!\nAtenciosamente,\nAna"), ("Ok, obrigado!\nAtenciosamente,\nAna", ""))

    def test_marker_only_in_first_half_is_kept(self):
        body = "Atenciosamente,\nseguem os detalhes abaixo.\n" + "linha " * 40 + "\nfim"
        self.assertEqual(split_signature(body)[1], "")

    def test_empty(self):
        self.assertEqual(split_signature(None), ("", ""))
        self.assertEqual(split_signature("  "), ("", ""))


class TimeFieldsTests(unittest.TestCase):
    def test_not_informed_stores_empty(self):
        self.assertEqual(activity_time_fields("Não informado"), ("", ""))
        self.assertEqual(activity_time_fields("Não informado", "09:00", "10:00"), ("", ""))

    def test_start_end_validates(self):
        import datetime as dt
        self.assertEqual(activity_time_fields("Início e fim", dt.time(9, 15), dt.time(10, 45)), ("09:15", "10:45"))
        with self.assertRaises(ValueError):
            activity_time_fields("Início e fim", None, dt.time(10))
        with self.assertRaises(ValueError):
            activity_time_fields("Início e fim", dt.time(10), dt.time(9))

    def test_stopwatch_requires_stopped_times(self):
        self.assertEqual(activity_time_fields("Cronômetro", "08:00", "08:30"), ("08:00", "08:30"))
        with self.assertRaises(ValueError):
            activity_time_fields("Cronômetro", None, None)

    def test_label_and_elapsed(self):
        self.assertEqual(activity_time_label({"start_time": "", "end_time": ""}), "sem tempo informado")
        self.assertEqual(activity_time_label({"start_time": None, "end_time": None}), "sem tempo informado")
        self.assertEqual(activity_time_label({"start_time": "08:00", "end_time": "09:30"}), "08:00–09:30 · 1 h 30 min")
        self.assertEqual(format_elapsed(7), "00:00:07")
        self.assertEqual(format_elapsed(3723), "01:02:03")
        self.assertEqual(format_elapsed(-5), "00:00:00")


if __name__ == "__main__":
    unittest.main()
