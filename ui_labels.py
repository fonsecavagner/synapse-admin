# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Valores internos e rótulos de tela (separação valor × rótulo).

Regra do projeto: a lógica (comparações, navegação, gravações) usa apenas os
códigos definidos aqui. O texto que a pessoa lê fica nos mapas ``*_LABELS``.
Nunca compare o resultado de um widget com o texto exibido: compare com o
código correspondente. O teste ``tests/test_label_value_separation.py`` falha
quando esse padrão é violado.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Navegação (menu lateral e roteamento de páginas)
# ---------------------------------------------------------------------------
NAV_OVERVIEW = "visao_geral"
NAV_CLIENTS_VIEW = "clientes_visualizar"
NAV_CLIENTS_CREATE = "clientes_cadastrar"
NAV_MACHINES_VIEW = "maquinas_visualizar"
NAV_MACHINES_CREATE = "maquinas_cadastrar"
NAV_ACCESSES_VIEW = "acessos_visualizar"
NAV_ACCESSES_CREATE = "acessos_cadastrar"
NAV_TICKETS = "chamados"
NAV_MONITORING = "monitoracao"
NAV_CRM = "crm"
NAV_FINANCE = "financeiro"
NAV_REPORTS = "relatorios"
NAV_COMPANY = "minha_empresa"
NAV_LICENSES = "licencas"
NAV_HTTPS_CERT = "certificado_https"
NAV_USERS = "usuarios"
NAV_AUDIT = "auditoria"
NAV_BACKUP = "backup"
NAV_RECREATE_DB = "recriar_banco"
NAV_EMAIL = "config_email"
NAV_EMAIL_TICKETS = "config_email_chamados"
NAV_TICKET_FIELDS = "campos_respostas"
NAV_TELEGRAM = "config_telegram"
NAV_TICKET_ALERTS = "notificacoes_internas"
NAV_PROPOSALS = "propostas"  # rota legada, redirecionada para NAV_CRM

NAV_LABELS: dict[str, str] = {
    NAV_OVERVIEW: "Visão geral",
    NAV_CLIENTS_VIEW: "Visualizar clientes",
    NAV_CLIENTS_CREATE: "Cadastrar clientes",
    NAV_MACHINES_VIEW: "Visualizar máquinas",
    NAV_MACHINES_CREATE: "Cadastrar máquinas",
    NAV_ACCESSES_VIEW: "Visualizar acessos",
    NAV_ACCESSES_CREATE: "Cadastrar acessos",
    NAV_TICKETS: "Chamados",
    NAV_MONITORING: "Monitoração",
    NAV_CRM: "CRM",
    NAV_FINANCE: "Financeiro",
    NAV_REPORTS: "Relatórios",
    NAV_COMPANY: "Minha empresa",
    NAV_LICENSES: "Licenças",
    NAV_HTTPS_CERT: "Certificado HTTPS",
    NAV_USERS: "Usuários",
    NAV_AUDIT: "Auditoria",
    NAV_BACKUP: "Backup e restauração",
    NAV_RECREATE_DB: "Recriar banco",
    NAV_EMAIL: "Configuração de e-mail",
    NAV_EMAIL_TICKETS: "Configuração de chamados por e-mail",
    NAV_TICKET_FIELDS: "Campos e respostas dos Chamados",
    NAV_TELEGRAM: "Configuração do Telegram",
    NAV_TICKET_ALERTS: "Notificações internas de chamados",
}

# Nomes antigos gravados em sessões abertas antes da separação (e sinônimos).
NAV_LEGACY: dict[str, str] = {
    label: code for code, label in NAV_LABELS.items()
}
NAV_LEGACY.update({
    "Visão Geral": NAV_OVERVIEW,
    "Monitoramento": NAV_MONITORING,
    "Monitoração e Gestão": NAV_MONITORING,
    "Propostas": NAV_CRM,
})


def nav_code(value: str | None, default: str = NAV_OVERVIEW) -> str:
    """Converte código, rótulo legado ou vazio em código de navegação."""
    text = str(value or "").strip()
    if not text:
        return default
    if text in NAV_LABELS:
        return text
    return NAV_LEGACY.get(text, default)


def nav_label(code: str) -> str:
    """Rótulo exibido para um código de navegação."""
    return NAV_LABELS.get(code, NAV_LABELS[NAV_OVERVIEW])


# Grupos expansíveis do menu (open_menu)
MENU_GROUP_CLIENTS = "grp_clientes"
MENU_GROUP_MACHINES = "grp_maquinas"
MENU_GROUP_ACCESSES = "grp_acessos"
MENU_GROUP_CRM = "grp_crm"
MENU_GROUP_SETTINGS = "grp_configuracoes"
MENU_GROUP_LABELS: dict[str, str] = {
    MENU_GROUP_CLIENTS: "Clientes",
    MENU_GROUP_MACHINES: "Máquinas",
    MENU_GROUP_ACCESSES: "Acessos",
    MENU_GROUP_CRM: "CRM",
    MENU_GROUP_SETTINGS: "Configurações",
}
MENU_GROUP_LEGACY: dict[str, str] = {label: code for code, label in MENU_GROUP_LABELS.items()}


def menu_group_code(value: str | None) -> str | None:
    if value in MENU_GROUP_LABELS:
        return value
    return MENU_GROUP_LEGACY.get(str(value or ""), None)


# ---------------------------------------------------------------------------
# Filtros e seletores cujo código compara o valor escolhido
# ---------------------------------------------------------------------------
FILTER_ALL = ""  # opção "todos"/"nenhum filtro"

# Empresa
COMPANY_ALL_LABEL = "Todas as empresas"
COMPANY_ALL = FILTER_ALL


def is_company_all(value: str | None) -> bool:
    return value in (None, "", COMPANY_ALL_LABEL)


# Prioridade de chamados (valores gravados no banco permanecem os mesmos)
TICKET_PRIORITIES = ("Urgente", "Alta", "Normal", "Baixa")
TICKET_PRIORITY_ALL_LABEL = "Todas"

# Modo de tempo da atividade do chamado
TIME_MODE_NONE = "none"
TIME_MODE_RANGE = "range"
TIME_MODE_STOPWATCH = "stopwatch"
TIME_MODE_OPTIONS = (TIME_MODE_NONE, TIME_MODE_RANGE, TIME_MODE_STOPWATCH)
TIME_MODE_LABELS = {
    TIME_MODE_NONE: "Não informado",
    TIME_MODE_RANGE: "Início e fim",
    TIME_MODE_STOPWATCH: "Cronômetro",
}
TIME_MODE_LEGACY = {label: code for code, label in TIME_MODE_LABELS.items()}


def time_mode_code(value: str | None) -> str:
    text = str(value or "").strip()
    if text in TIME_MODE_LABELS:
        return text
    return TIME_MODE_LEGACY.get(text, TIME_MODE_NONE)


# Eventos das configurações do Telegram
TG_EVENT_OPENING = "opening"
TG_EVENT_MOVEMENT = "movement"
TG_EVENT_CLOSURE = "closure"
TG_EVENTS = (TG_EVENT_OPENING, TG_EVENT_MOVEMENT, TG_EVENT_CLOSURE)
TG_EVENT_LABELS = {
    TG_EVENT_OPENING: "Abertura",
    TG_EVENT_MOVEMENT: "Movimentação",
    TG_EVENT_CLOSURE: "Fechamento",
}
TG_EVENT_LEGACY = {label: code for code, label in TG_EVENT_LABELS.items()}


def tg_event_code(value: str | None) -> str | None:
    if value in TG_EVENT_LABELS:
        return value
    return TG_EVENT_LEGACY.get(str(value or ""), None)


# Perfis (papéis) do sistema
ROLE_OPERATOR = "operator"
ROLE_VIEWER = "viewer"
ROLE_DASHBOARD_VIEWER = "dashboard_viewer"
ROLE_ADMIN = "admin"
ROLE_OPTIONS = (ROLE_OPERATOR, ROLE_VIEWER, ROLE_DASHBOARD_VIEWER, ROLE_ADMIN)
ROLE_LABELS = {
    ROLE_OPERATOR: "Usuário",
    ROLE_VIEWER: "Visualizador",
    ROLE_DASHBOARD_VIEWER: "Visualizador de painéis",
    ROLE_ADMIN: "Administrador",
}
ROLE_LEGACY = {label: code for code, label in ROLE_LABELS.items()}


def role_code(value: str | None) -> str:
    if value in ROLE_LABELS:
        return value
    return ROLE_LEGACY.get(str(value or ""), ROLE_OPERATOR)


# Filtro de hostname nos dashboards personalizados
DASH_FILTER_INCLUDE = "include"
DASH_FILTER_EXCLUDE = "exclude"
DASH_FILTER_OPTIONS = (DASH_FILTER_INCLUDE, DASH_FILTER_EXCLUDE)
DASH_FILTER_LABELS = {
    DASH_FILTER_INCLUDE: "Incluir correspondências",
    DASH_FILTER_EXCLUDE: "Excluir correspondências",
}
DASH_FILTER_LEGACY = {label: code for code, label in DASH_FILTER_LABELS.items()}


def dashboard_filter_code(value: str | None) -> str:
    if value in DASH_FILTER_LABELS:
        return value
    return DASH_FILTER_LEGACY.get(str(value or ""), DASH_FILTER_INCLUDE)


# Escopo das janelas de manutenção
MAINT_SCOPE_CLIENT = "client"
MAINT_SCOPE_HOST = "host"
MAINT_SCOPE_TAG = "tag"
MAINT_SCOPE_OPTIONS = (MAINT_SCOPE_CLIENT, MAINT_SCOPE_HOST, MAINT_SCOPE_TAG)
MAINT_SCOPE_LABELS = {
    MAINT_SCOPE_CLIENT: "Cliente",
    MAINT_SCOPE_HOST: "Host",
    MAINT_SCOPE_TAG: "Rótulo (tag)",
}
MAINT_SCOPE_LEGACY = {label: code for code, label in MAINT_SCOPE_LABELS.items()}


def maintenance_scope_code(value: str | None) -> str:
    if value in MAINT_SCOPE_LABELS:
        return value
    return MAINT_SCOPE_LEGACY.get(str(value or ""), MAINT_SCOPE_CLIENT)


# Tipo de janela (pontual ou recorrente)
MAINT_KIND_ONCE = "once"
MAINT_KIND_RECURRING = "recurring"
MAINT_KIND_OPTIONS = (MAINT_KIND_ONCE, MAINT_KIND_RECURRING)
MAINT_KIND_LABELS = {MAINT_KIND_ONCE: "Pontual", MAINT_KIND_RECURRING: "Recorrente"}
MAINT_KIND_LEGACY = {label: code for code, label in MAINT_KIND_LABELS.items()}


def maintenance_kind_code(value: str | None) -> str:
    if value in MAINT_KIND_LABELS:
        return value
    return MAINT_KIND_LEGACY.get(str(value or ""), MAINT_KIND_ONCE)


# Alvos SNMP de um host coletor dentro da janela de manutenção
MAINT_SNMP_ALL = "all"
MAINT_SNMP_SPECIFIC = "specific"
MAINT_SNMP_SCOPE_OPTIONS = (MAINT_SNMP_ALL, MAINT_SNMP_SPECIFIC)
MAINT_SNMP_SCOPE_LABELS = {
    MAINT_SNMP_ALL: "Todos os alvos SNMP coletados",
    MAINT_SNMP_SPECIFIC: "Alvos SNMP específicos",
}
MAINT_SNMP_SCOPE_LEGACY = {label: code for code, label in MAINT_SNMP_SCOPE_LABELS.items()}


def maintenance_snmp_scope_code(value: str | None) -> str:
    if value in MAINT_SNMP_SCOPE_LABELS:
        return value
    return MAINT_SNMP_SCOPE_LEGACY.get(str(value or ""), MAINT_SNMP_ALL)


# Período do relatório de SLA
SLA_PERIOD_CURRENT_MONTH = "current_month"
SLA_PERIOD_PREVIOUS_MONTH = "previous_month"
SLA_PERIOD_LAST_30 = "last_30"
SLA_PERIOD_OPTIONS = (SLA_PERIOD_CURRENT_MONTH, SLA_PERIOD_PREVIOUS_MONTH, SLA_PERIOD_LAST_30)
SLA_PERIOD_LABELS = {
    SLA_PERIOD_CURRENT_MONTH: "Mês atual",
    SLA_PERIOD_PREVIOUS_MONTH: "Mês anterior",
    SLA_PERIOD_LAST_30: "Últimos 30 dias",
}
SLA_PERIOD_LEGACY = {label: code for code, label in SLA_PERIOD_LABELS.items()}

# Previsões · falhas sem aviso (códigos em prediction_outcomes.MISS_FAMILIES)
MISS_FAMILY_LABELS = {
    "capacity": "Capacidade (disco, memória, CPU)",
    "anomaly": "Comportamento fora do padrão",
    "hardware": "Hardware (SMART)",
    "operational": "Operacional (agente, coleta, certificado, backup)",
    "security": "Segurança (SCA)",
}
MISS_ITEM_ANY = ""  # "qualquer item" (gravado como item_key vazio)
MISS_ITEM_OTHER = "__other__"  # "outro…": o item é digitado
MISS_ITEM_LABELS = {MISS_ITEM_ANY: "— qualquer item —", MISS_ITEM_OTHER: "outro…"}

# Sentinela "qualquer" nos seletores de regras de resposta (gravado como "" no banco)
SELECT_ANY = ""

# Conta de e-mail a criar/editar (Email do sistema)
SMTP_NEW_ACCOUNT = "__new__"

# Visão principal de Chamados
TICKET_VIEW_DASHBOARD = "dashboard"
TICKET_VIEW_LIST = "list"
TICKET_VIEW_OPTIONS = (TICKET_VIEW_DASHBOARD, TICKET_VIEW_LIST)
TICKET_VIEW_LABELS = {TICKET_VIEW_DASHBOARD: "Dashboard", TICKET_VIEW_LIST: "Lista de chamados"}
TICKET_VIEW_LEGACY = {label: code for code, label in TICKET_VIEW_LABELS.items()}

# Classificação de virtualização da máquina (valor gravado = VIRTUALIZATION_ROLE_STORED)
MACHINE_VIRT_NONE = ""
MACHINE_VIRT_HYPERVISOR = "hypervisor"
MACHINE_VIRT_VM = "vm"
MACHINE_VIRT_OPTIONS = (MACHINE_VIRT_NONE, MACHINE_VIRT_HYPERVISOR, MACHINE_VIRT_VM)
MACHINE_VIRT_LABELS = {MACHINE_VIRT_NONE: "Nenhuma", MACHINE_VIRT_HYPERVISOR: "Virtualizador", MACHINE_VIRT_VM: "VM"}
VIRTUALIZATION_ROLE_STORED = {MACHINE_VIRT_NONE: "", MACHINE_VIRT_HYPERVISOR: "Virtualizador", MACHINE_VIRT_VM: "VM"}

# Tipo de página de dashboard
DASH_TYPE_GRID = "grid"
DASH_TYPE_MAP = "map"
DASH_TYPE_OPTIONS = (DASH_TYPE_GRID, DASH_TYPE_MAP)
DASH_TYPE_LABELS = {DASH_TYPE_GRID: "Grade", DASH_TYPE_MAP: "Mapa"}

# Tipo de monitoração no pareamento de máquina
PAIR_MODE_AGENT = "agent"
PAIR_MODE_SNMP = "snmp"
PAIR_MODE_OPTIONS = (PAIR_MODE_AGENT, PAIR_MODE_SNMP)
PAIR_MODE_LABELS = {PAIR_MODE_AGENT: "Agente", PAIR_MODE_SNMP: "SNMP"}


# Modo visual do tema (valores gravados em interface_preferences)
THEME_DARK = "Escuro"
THEME_LIGHT = "Claro"


def label_func(mapping: dict[str, str], empty_label: str = ""):
    """Cria um ``format_func`` para widgets cujo valor é um código."""
    def _label(code):
        if code in mapping:
            return mapping[code]
        if code in ("", None):
            return empty_label
        return str(code)
    return _label
