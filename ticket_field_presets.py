# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Recommended cascade of ticket fields (docs: recomendacoes-campos-chamados.pdf).

The structure is imported once into `ticket_custom_fields` / `ticket_custom_field_options`
and then behaves exactly like fields created by hand: rename, reorder, change the parent
option, deactivate or remove them in Configurações → Campos e respostas dos Chamados.
Importing again only adds what is missing (idempotent).
"""
from __future__ import annotations

from typing import Any
from collections.abc import Mapping

ROOT_FIELD = "Tipo de suporte"
SYSTEM_FIELD = "Sistema ou serviço"
COMPONENT_FIELD = "Componente"
EVENT_FIELD = "Evento ou sintoma"
FALLBACK_OPTION = "Outro"

# root option -> system -> component -> [events]
SUPPORT_TREE: dict[str, dict[str, dict[str, list[str]]]] = {
    "TI": {
        "Monitoração Synapse": {
            "Agente Synapse": ["Agente offline ou sem telemetria", "Política pendente", "Atualização do agente", "Instalação ou pareamento", "Item não monitorado"],
            "Coletas SNMP": ["Alvo sem resposta", "Teste de comunicação", "Coleta parcial ou item perdido", "Aprovação de item descoberto"],
            "Notificações e chamados automáticos": ["Notificação excessiva ou repetida", "Regra de agrupamento", "Telegram ou e-mail", "Chamado aberto ou não fechado pelo alerta"],
            "Dashboard e relatórios": ["Visão Geral de Clientes", "Dashboard personalizado", "Relatório de monitoração"],
        },
        "Segurança (SCA)": {
            "Varredura CIS Nível 1": ["Regra em falha (FAIL)", "Regra sem avaliação (UNKNOWN)", "Horário ou frequência da varredura", "Máquina sem coleta"],
            "Outros perfis (SSG, STIG, HardeningKitty)": ["Regra em falha", "Perfil não aplicado à máquina"],
            "Vulnerabilidades (pacotes/CVE)": ["Pacote vulnerável", "Atualização necessária"],
            "Exceções e aprendizado": ["Exceção solicitada", "Falso positivo"],
        },
        "Servidores e virtualização": {
            "Windows Server": ["Serviço parado", "Disco cheio", "Memória ou CPU", "Atualizações"],
            "Proxmox, Hyper-V, Nutanix": ["Host ou nó indisponível", "VM desligada", "Storage"],
            "Docker, Podman, Kubernetes": ["Container parado", "Daemon indisponível", "Nó ou pod em falha"],
            "QEMU, libvirt, LXC": ["VM/CT indisponível", "Erro de inicialização"],
        },
        "Armazenamento e discos": {
            "Discos (SMART)": ["Setores com defeito", "Temperatura alta", "Desgaste", "Disco não monitorado"],
            "RAID, ZFS, LVM, Ceph": ["Degradação", "Resincronização", "Espaço"],
        },
        "Redes": {
            "Switch, roteador, firewall UTM (SNMP)": ["Porta caiu", "Temperatura", "Fonte/UPS", "Sem resposta SNMP"],
            "Firewall local (nftables, iptables, PF)": ["Sem regras detectáveis", "Política alterada"],
            "Link ou operadora, Wi-Fi": ["Queda de link", "Lentidão", "Reconexão"],
            "DNS, DHCP, VPN": ["Resolução falhando", "Pool esgotado", "Conexão recusada"],
        },
        "E-mail e colaboração": {
            "Microsoft 365, Google Workspace": ["Caixa bloqueada", "Senha ou MFA", "Licença"],
            "Servidor SMTP e caixa de chamados": ["Envio falhando", "Recebimento parado", "Limite de anexo"],
        },
        "Acessos e usuários": {
            "Usuário do sistema": ["Criação", "Alteração de permissão ou cliente", "Bloqueio por senha errada", "MFA"],
            "Acessos do cliente": ["Senha esquecida", "Expiração", "Acesso remoto"],
        },
        "Estações de trabalho": {
            "Windows": ["Sistema lento", "Impressora", "Aplicativo", "Antivírus", "Backup"],
            "Linux, BSD, macOS": ["Sistema", "Atualização", "Serviço local"],
        },
        "Serviços Linux": {
            "Apache, Nginx, HAProxy": ["Serviço parado", "Erro de configuração"],
            "PostgreSQL, MySQL, MariaDB, MongoDB, Redis": ["Conexões", "Replicação", "Espaço"],
            "JVM, CUPS, NFS, quotas": ["Aplicação", "Fila de impressão", "Montagem", "Limite"],
        },
    },
    "Comercial": {
        "Clientes": {"Geral": ["Cadastro", "Dados fiscais", "SLA ou tipo de atendimento"]},
        "Propostas": {"Geral": ["Criação", "Envio", "Aprovação", "Modelo"]},
        "CRM": {"Geral": ["Lead", "Oportunidade", "Negociação", "Perdida"]},
    },
    "Financeiro": {
        "Contas a receber, faturas e NFS-e": {"Geral": ["Fatura enviada", "Pagamento", "Reajuste", "Renegociação"]},
        "Contas a pagar e despesas": {"Geral": ["Vencimento", "Reembolso"]},
    },
    "Administrativo": {
        "Contratos e SLA": {"Geral": ["Renovação", "Violação de SLA", "Inclusão de máquina"]},
        "Documentação e treinamento": {"Geral": ["POP", "Manual", "Treinamento"]},
    },
}

INDEPENDENT_FIELDS: list[tuple[str, list[str]]] = [
    ("Tipo de ocorrência", ["Incidente", "Problema", "Mudança", "Requisição de serviço", "Melhoria", "Informação"]),
    ("Origem do chamado", ["Monitoração automática", "Varredura SCA", "E-mail", "Telefone", "WhatsApp", "Portal", "Presencial"]),
    ("Impacto", ["1 usuário", "Setor", "Site inteiro", "Todos os clientes"]),
    ("Urgência", ["Imediata", "Alta", "Média", "Baixa"]),
    ("Ambiente", ["Produção", "Homologação", "Testes"]),
    ("Reincidente (30 dias)", ["Sim", "Não"]),
    ("Aguardando terceiro", ["Nenhum", "Fornecedor", "Operadora", "Fabricante", "O cliente"]),
]


def preset_definition() -> dict[str, list[dict[str, Any]]]:
    """Flat definition with stable keys: fields (key, name, parent_key, sort_order) and options."""
    fields: list[dict[str, Any]] = []
    options: list[dict[str, Any]] = []
    seen_fields: set[str] = set()
    order_counters: dict[str, int] = {}

    def add_field(key: str, name: str, parent: str | None, order: int) -> None:
        if key not in seen_fields:
            seen_fields.add(key)
            fields.append({"key": key, "name": name, "parent_key": parent, "sort_order": order})

    def add_option(field_key: str, label: str, parent_option_key: str | None, order: int) -> None:
        if any(o["field_key"] == field_key and o["label"] == label and o["parent_option_key"] == parent_option_key for o in options):
            return
        # stable key derived from the branch order, so the importer can link children to parents
        order_counters[parent_option_key or "root"] = order_counters.get(parent_option_key or "root", 0) + 1
        option = {"field_key": field_key, "label": label, "parent_option_key": parent_option_key, "sort_order": order}
        option["key"] = f"{parent_option_key or 'root'}/{field_key}-{order_counters[parent_option_key or 'root']}"
        options.append(option)

    add_field("root", ROOT_FIELD, None, 10)
    add_field("system", SYSTEM_FIELD, "root", 10)
    add_field("component", COMPONENT_FIELD, "system", 10)
    add_field("event", EVENT_FIELD, "component", 10)
    for root_index, (root_label, systems) in enumerate(SUPPORT_TREE.items(), start=1):
        add_option("root", root_label, None, root_index)
        root_key = next(o["key"] for o in options if o["field_key"] == "root" and o["label"] == root_label and o["parent_option_key"] is None)
        for system_index, (system_label, components) in enumerate(systems.items(), start=1):
            add_option("system", system_label, root_key, system_index)
            system_key = next(o["key"] for o in options if o["field_key"] == "system" and o["label"] == system_label and o["parent_option_key"] == root_key)
            for component_index, (component_label, events) in enumerate(components.items(), start=1):
                add_option("component", component_label, system_key, component_index)
                component_key = next(o["key"] for o in options if o["field_key"] == "component" and o["label"] == component_label and o["parent_option_key"] == system_key)
                for event_index, event_label in enumerate([*events, FALLBACK_OPTION], start=1):
                    add_option("event", event_label, component_key, event_index)
    for field_order, (name, labels) in enumerate(INDEPENDENT_FIELDS, start=1):
        field_key = f"independent-{field_order}"
        add_field(field_key, name, None, 20 + field_order)
        for option_index, label in enumerate(labels, start=1):
            add_option(field_key, label, None, option_index)
    return {"fields": fields, "options": options}


def preset_summary(definition: Mapping[str, list[dict[str, Any]]] | None = None) -> dict[str, int]:
    definition = definition or preset_definition()
    return {
        "fields": len(definition["fields"]),
        "options": len(definition["options"]),
        "roots": len(SUPPORT_TREE),
        "systems": sum(len(systems) for systems in SUPPORT_TREE.values()),
    }


def _row_value(row: Any, index: int = 0) -> Any:
    if row is None:
        return None
    if isinstance(row, Mapping):
        return row.get("id")
    try:
        return row[index]
    except (TypeError, KeyError, IndexError):
        return None


def import_ticket_field_preset(conn, definition: Mapping[str, list[dict[str, Any]]] | None = None) -> dict[str, int]:
    """Insert the missing fields/options. Existing ones (same name and same parent) are reused."""
    definition = definition or preset_definition()
    ensure_option_uniqueness(conn)
    field_ids: dict[str, int] = {}
    option_ids: dict[str, int] = {}
    result = {"fields_created": 0, "fields_reused": 0, "options_created": 0, "options_reused": 0}
    for item in definition["fields"]:
        parent_key = item["parent_key"]
        parent_id = field_ids[parent_key] if parent_key else None
        if parent_key:
            existing = conn.execute("SELECT id FROM ticket_custom_fields WHERE name=%s AND parent_field_id=%s ORDER BY id LIMIT 1", (item["name"], parent_id)).fetchone()
        else:
            existing = conn.execute("SELECT id FROM ticket_custom_fields WHERE name=%s AND parent_field_id IS NULL ORDER BY id LIMIT 1", (item["name"],)).fetchone()
        if existing:
            field_ids[item["key"]] = int(_row_value(existing))
            result["fields_reused"] += 1
            continue
        created = conn.execute(
            "INSERT INTO ticket_custom_fields(name,parent_field_id,sort_order,required,enabled) VALUES(%s,%s,%s,FALSE,TRUE) RETURNING id",
            (item["name"], parent_id, int(item["sort_order"])),
        ).fetchone()
        field_ids[item["key"]] = int(_row_value(created))
        result["fields_created"] += 1
    for item in definition["options"]:
        field_id = field_ids[item["field_key"]]
        parent_option_id = option_ids.get(item["parent_option_key"]) if item["parent_option_key"] else None
        if parent_option_id is None:
            existing = conn.execute("SELECT id FROM ticket_custom_field_options WHERE field_id=%s AND label=%s AND parent_option_id IS NULL ORDER BY id LIMIT 1", (field_id, item["label"])).fetchone()
        else:
            existing = conn.execute("SELECT id FROM ticket_custom_field_options WHERE field_id=%s AND label=%s AND parent_option_id=%s ORDER BY id LIMIT 1", (field_id, item["label"], parent_option_id)).fetchone()
        if existing:
            option_ids[item["key"]] = int(_row_value(existing))
            result["options_reused"] += 1
            continue
        created = conn.execute(
            "INSERT INTO ticket_custom_field_options(field_id,label,value,parent_option_id,sort_order,enabled) VALUES(%s,%s,'',%s,%s,TRUE) RETURNING id",
            (field_id, item["label"], parent_option_id, int(item["sort_order"])),
        ).fetchone()
        option_ids[item["key"]] = int(_row_value(created))
        result["options_created"] += 1
    return result


def ensure_option_uniqueness(conn) -> None:
    """A label may repeat inside the same field only under a different parent option.

    Installations created before 1.6.6 carry UNIQUE(field_id,label); it is replaced by
    UNIQUE(field_id,label,parent_option_id) when the administrator imports the preset.
    """
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_ticket_custom_options_field_label_parent ON ticket_custom_field_options(field_id,label,parent_option_id)")
    conn.execute("ALTER TABLE ticket_custom_field_options DROP CONSTRAINT IF EXISTS ticket_custom_field_options_field_id_label_key")
