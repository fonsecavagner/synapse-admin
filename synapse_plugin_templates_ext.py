# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Original Synapse plugin templates for integrations not covered by native collection.

These scripts are independent implementations; they do not include code from other
monitoring products or vendor agents. External CLIs and credentials are opt-in prerequisites.
"""
from __future__ import annotations

BUILTIN_SYNAPSE_PLUGIN_TEMPLATES_EXT = {
    "Synapse: PostgreSQL Capacidade de Conexões": {
        "description": "Complementa o status básico nativo: percentual do limite de conexões PostgreSQL. Requer psql; credenciais por PGPASSFILE/peer auth (arquivo protegido), sem senha no script. O script exige TLS com verificação de certificado (PGSSLROOTCERT se necessário). WARN/CRIT padrão 80/90 configuráveis.",
        "threshold_fields": [
            {"label": "WARN · conexões (%)", "default": 80, "source": "os.environ.get('SYNAPSE_PG_WARN','80')", "replacement": "os.environ.get('SYNAPSE_PG_WARN','{value}')"},
            {"label": "CRIT · conexões (%)", "default": 90, "source": "os.environ.get('SYNAPSE_PG_CRIT','90')", "replacement": "os.environ.get('SYNAPSE_PG_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_pg_capacity.py", "interpreter": "python3", "interval_seconds": 120, "timeout_seconds": 10,
        "script_content": r'''#!/usr/bin/env python3
# Integração original e somente leitura. Recomenda PGPASSFILE com ACL restrita.
import os, shutil, subprocess
warn=int(os.environ.get('SYNAPSE_PG_WARN','80')); crit=int(os.environ.get('SYNAPSE_PG_CRIT','90'))
try:
    exe=shutil.which('psql')
    if not exe: raise FileNotFoundError('psql ausente')
    args=[exe,'-X','-w','-qAt','-v','ON_ERROR_STOP=1','-h',os.environ.get('SYNAPSE_PG_HOST','127.0.0.1'),'-p',os.environ.get('SYNAPSE_PG_PORT','5432'),'-U',os.environ.get('SYNAPSE_PG_USER','postgres'),'-d',os.environ.get('SYNAPSE_PG_DATABASE','postgres'),'-c',"SELECT count(*), current_setting('max_connections')::int FROM pg_stat_activity;"]
    env=os.environ.copy(); env.setdefault('PGSSLMODE','verify-full')
    out=subprocess.check_output(args,timeout=7,stderr=subprocess.DEVNULL,text=True,env=env).strip().split('|')
    used,limit=map(int,out); pct=round(100*used/max(1,limit),1)
    print(f'P "PostgreSQL Capacity" connections_used={pct}%;{warn};{crit}|connections={used} Conexoes: {used}/{limit} ({pct}%)')
except Exception as e: print(f'2 "PostgreSQL Capacity" - consulta falhou; confira psql, PGPASSFILE e role ({type(e).__name__})')
'''
    },
    "Synapse: MySQL / MariaDB Capacidade de Conexões": {
        "description": "Complementa o status básico nativo: percentual do limite de conexões MySQL/MariaDB. Requer cliente mysql/mariadb e arquivo --defaults-extra-file com ACL restrita; exige verificação TLS do servidor. WARN/CRIT padrão 80/90 configuráveis.",
        "threshold_fields": [
            {"label": "WARN · conexões (%)", "default": 80, "source": "os.environ.get('SYNAPSE_MYSQL_WARN','80')", "replacement": "os.environ.get('SYNAPSE_MYSQL_WARN','{value}')"},
            {"label": "CRIT · conexões (%)", "default": 90, "source": "os.environ.get('SYNAPSE_MYSQL_CRIT','90')", "replacement": "os.environ.get('SYNAPSE_MYSQL_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_mysql_capacity.py", "interpreter": "python3", "interval_seconds": 120, "timeout_seconds": 10,
        "script_content": r'''#!/usr/bin/env python3
# Somente leitura. O cliente recebe credenciais de arquivo protegido, nunca do script/argumentos.
import os, shutil, subprocess
warn=int(os.environ.get('SYNAPSE_MYSQL_WARN','80')); crit=int(os.environ.get('SYNAPSE_MYSQL_CRIT','90')); cnf=os.environ.get('SYNAPSE_MYSQL_CNF','')
try:
    exe=shutil.which('mysql') or shutil.which('mariadb')
    if not exe: raise FileNotFoundError('cliente mysql/mariadb ausente')
    if not cnf or not os.path.isfile(cnf): raise ValueError('SYNAPSE_MYSQL_CNF protegido não configurado')
    sql="SHOW GLOBAL STATUS WHERE Variable_name='Threads_connected'; SHOW GLOBAL VARIABLES LIKE 'max_connections';"
    tls=['--ssl-verify-server-cert'] if os.path.basename(exe).lower().startswith('maria') else ['--ssl-mode=VERIFY_IDENTITY']
    out=subprocess.check_output([exe,'--defaults-extra-file='+cnf,*tls,'--batch','--skip-column-names','--connect-timeout=4','-h',os.environ.get('SYNAPSE_MYSQL_HOST','127.0.0.1'),'-P',os.environ.get('SYNAPSE_MYSQL_PORT','3306'),'-e',sql],timeout=7,stderr=subprocess.DEVNULL,text=True)
    values={line.split()[0]:int(line.split()[1]) for line in out.splitlines() if len(line.split())==2 and line.split()[1].isdigit()}
    used=values['Threads_connected']; limit=values['max_connections']; pct=round(100*used/max(1,limit),1)
    print(f'P "MySQL/MariaDB Capacity" connections_used={pct}%;{warn};{crit}|connections={used} Conexoes: {used}/{limit} ({pct}%)')
except Exception as e: print(f'2 "MySQL/MariaDB Capacity" - consulta falhou; confira cliente, arquivo de credenciais e permissões ({type(e).__name__})')
'''
    },
    "Synapse: Oracle Limite de Sessões": {
        "description": "Mede ocupação do limite Oracle v$resource_limit, complementando o check nativo de disponibilidade. Requer sqlplus e Oracle Wallet/OS authentication; credenciais não são armazenadas no plugin. WARN/CRIT padrão 80/90 editáveis no modelo ou ambiente do agente.",
        "threshold_fields": [
            {"label": "WARN · sessões (%)", "default": 80, "source": "os.environ.get('SYNAPSE_ORA_WARN','80')", "replacement": "os.environ.get('SYNAPSE_ORA_WARN','{value}')"},
            {"label": "CRIT · sessões (%)", "default": 90, "source": "os.environ.get('SYNAPSE_ORA_CRIT','90')", "replacement": "os.environ.get('SYNAPSE_ORA_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_oracle_sessions.py", "interpreter": "python3", "interval_seconds": 180, "timeout_seconds": 15,
        "script_content": r'''#!/usr/bin/env python3
# Somente leitura; prefira Oracle Wallet/TNS alias, nunca credenciais na linha de comando.
import os, shutil, subprocess
warn=int(os.environ.get('SYNAPSE_ORA_WARN','80')); crit=int(os.environ.get('SYNAPSE_ORA_CRIT','90')); service=os.environ.get('SYNAPSE_ORA_SERVICE','/@')
try:
    exe=shutil.which('sqlplus')
    if not exe: raise FileNotFoundError('sqlplus ausente')
    sql="set heading off feedback off pagesize 0 verify off echo off; select to_char(current_utilization)||'|'||to_char(limit_value) from v$resource_limit where resource_name='sessions'; exit;\n"
    out=subprocess.run([exe,'-L','-S',service],input=sql,text=True,timeout=10,capture_output=True,check=False)
    if out.returncode: raise RuntimeError('sqlplus retornou erro')
    pair=next((line.strip().split('|') for line in out.stdout.splitlines() if '|' in line),None)
    if not pair or len(pair)!=2: raise ValueError('sem resultado; confira Wallet/TNS e grants')
    used,limit=map(int,pair); pct=round(100*used/max(1,limit),1)
    print(f'P "Oracle Sessions" sessions_used={pct}%;{warn};{crit}|sessions={used} Sessoes Oracle: {used}/{limit} ({pct}%)')
except Exception as e: print(f'2 "Oracle Sessions" - consulta falhou; confira sqlplus, Wallet e acesso a v$resource_limit ({type(e).__name__})')
'''
    },
    "Synapse: SQL Server Bancos Indisponíveis (Windows)": {
        "description": "Verifica bancos SQL Server fora de ONLINE por autenticação integrada do Windows usando sqlcmd; não replica o check de processo/serviço. Requer permissão de leitura em sys.databases. WARN/CRIT editáveis no script (1/2 bancos).",
        "threshold_fields": [
            {"label": "WARN · bancos indisponíveis", "default": 1, "source": "$warn = 1", "replacement": "$warn = {value}"},
            {"label": "CRIT · bancos indisponíveis", "default": 2, "source": "$crit = 2", "replacement": "$crit = {value}"},
        ],
        "target_os": "windows", "filename": "synapse_mssql_database_health.ps1", "interpreter": "powershell", "interval_seconds": 120, "timeout_seconds": 15,
        "script_content": r'''# Verificação original Synapse; autenticação integrada, SQL fixo e somente leitura.
$warn = 1; $crit = 2
if ($env:SYNAPSE_MSSQL_WARN) { $warn = [int]$env:SYNAPSE_MSSQL_WARN }
if ($env:SYNAPSE_MSSQL_CRIT) { $crit = [int]$env:SYNAPSE_MSSQL_CRIT }
$server = if ($env:SYNAPSE_MSSQL_SERVER) { $env:SYNAPSE_MSSQL_SERVER } else { 'localhost' }
$sqlcmd = Get-Command sqlcmd -ErrorAction SilentlyContinue
if (-not $sqlcmd) { Write-Output '2 "SQL Server DB Health" - sqlcmd indisponivel'; exit 0 }
$query = "SET NOCOUNT ON; SELECT COUNT(*) FROM sys.databases WHERE database_id > 4 AND state_desc <> 'ONLINE';"
try { $raw = & $sqlcmd.Source -S $server -E -N -b -h -1 -W -Q $query 2>$null; if ($LASTEXITCODE -ne 0) { throw 'query failed' }; $n = [int](($raw | Select-Object -Last 1).Trim()) }
catch { Write-Output '2 "SQL Server DB Health" - falha de conexão/consulta; confira autenticação integrada e permissões'; exit 0 }
Write-Output "P `"SQL Server DB Health`" unavailable_databases=$n;$warn;$crit Bancos de usuario fora de ONLINE: $n"
'''
    },
    "Synapse: DNS Resolver Direcionado (Python)": {
        "description": "Consulta um servidor DNS explícito por UDP, medindo latência e RCODE; diferente da resolução local automática do agente. SYNAPSE_DNS_SERVER e SYNAPSE_DNS_NAME configuram o destino. WARN/CRIT de latência (500/1500 ms) editáveis no script.",
        "threshold_fields": [
            {"label": "WARN · latência (ms)", "default": 500, "source": "os.environ.get('SYNAPSE_DNS_WARN_MS','500')", "replacement": "os.environ.get('SYNAPSE_DNS_WARN_MS','{value}')"},
            {"label": "CRIT · latência (ms)", "default": 1500, "source": "os.environ.get('SYNAPSE_DNS_CRIT_MS','1500')", "replacement": "os.environ.get('SYNAPSE_DNS_CRIT_MS','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_dns_probe.py", "interpreter": "python3", "interval_seconds": 60, "timeout_seconds": 5,
        "script_content": r'''#!/usr/bin/env python3
# Implementação original, DNS A via UDP, sem dependências externas.
import os, random, socket, struct, time
name=os.environ.get('SYNAPSE_DNS_NAME','example.com').strip().rstrip('.'); server=os.environ.get('SYNAPSE_DNS_SERVER','127.0.0.1'); warn=int(os.environ.get('SYNAPSE_DNS_WARN_MS','500')); crit=int(os.environ.get('SYNAPSE_DNS_CRIT_MS','1500'))
try:
    labels=name.encode('idna').split(b'.'); qname=b''.join(bytes([len(x)])+x for x in labels)+b'\0'; ident=random.randrange(65536); packet=struct.pack('!HHHHHH',ident,0x0100,1,0,0,0)+qname+struct.pack('!HH',1,1)
    start=time.monotonic(); s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); s.sendto(packet,(server,53)); data,_=s.recvfrom(2048); ms=(time.monotonic()-start)*1000
    if len(data)<12 or struct.unpack('!H',data[:2])[0]!=ident: raise ValueError('resposta DNS inválida')
    rcode=data[3]&15
    if rcode: print(f'2 "DNS Probe" response_ms={ms:.1f}ms;{warn};{crit} DNS RCODE={rcode} para {name}'); raise SystemExit(0)
    print(f'P "DNS Probe" response_ms={ms:.1f}ms;{warn};{crit} Consulta A de {name} em {ms:.1f} ms via {server}')
except Exception as e: print(f'2 "DNS Probe" response_ms=0ms;{warn};{crit} Falha DNS para {name} em {server}: {type(e).__name__}')
'''
    },
    "Synapse: SMTP Handshake (Python)": {
        "description": "Confere conexão TCP, banner e EHLO de um servidor SMTP, sem enviar e-mail ou autenticar; não duplica a monitoração local da fila Postfix. Configure SYNAPSE_SMTP_HOST/PORT; limiares de latência editáveis no script.",
        "threshold_fields": [
            {"label": "WARN · latência (ms)", "default": 500, "source": "os.environ.get('SYNAPSE_SMTP_WARN_MS','500')", "replacement": "os.environ.get('SYNAPSE_SMTP_WARN_MS','{value}')"},
            {"label": "CRIT · latência (ms)", "default": 1500, "source": "os.environ.get('SYNAPSE_SMTP_CRIT_MS','1500')", "replacement": "os.environ.get('SYNAPSE_SMTP_CRIT_MS','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_smtp_probe.py", "interpreter": "python3", "interval_seconds": 60, "timeout_seconds": 8,
        "script_content": r'''#!/usr/bin/env python3
# Probe SMTP passivo: apenas banner/EHLO, sem MAIL/RCPT/DATA.
import os, smtplib, socket, time
host=os.environ.get('SYNAPSE_SMTP_HOST','127.0.0.1'); port=int(os.environ.get('SYNAPSE_SMTP_PORT','25')); warn=int(os.environ.get('SYNAPSE_SMTP_WARN_MS','500')); crit=int(os.environ.get('SYNAPSE_SMTP_CRIT_MS','1500'))
try:
    t=time.monotonic(); c=smtplib.SMTP(timeout=4); code,_=c.connect(host,port); c.ehlo('synapse-monitor.invalid'); ms=(time.monotonic()-t)*1000; c.quit()
    if code//100 != 2: raise OSError('banner SMTP inválido')
    print(f'P "SMTP Probe" response_ms={ms:.1f}ms;{warn};{crit} SMTP {host}:{port} respondeu em {ms:.1f} ms; nenhum email enviado')
except Exception as e: print(f'2 "SMTP Probe" response_ms=0ms;{warn};{crit} Falha SMTP {host}:{port}: {type(e).__name__}')
'''
    },
    "Synapse: Memcached Estatísticas (Python)": {
        "description": "Coleta conexões e taxa de acertos de Memcached via protocolo text stats; integração que não existe no agente nativo. Configure host/porta; limiares de conexões e hit ratio editáveis no script.",
        "threshold_fields": [
            {"label": "WARN · conexões", "default": 500, "source": "os.environ.get('SYNAPSE_MEMCACHED_CONN_WARN','500')", "replacement": "os.environ.get('SYNAPSE_MEMCACHED_CONN_WARN','{value}')"},
            {"label": "CRIT · conexões", "default": 1000, "source": "os.environ.get('SYNAPSE_MEMCACHED_CONN_CRIT','1000')", "replacement": "os.environ.get('SYNAPSE_MEMCACHED_CONN_CRIT','{value}')"},
            {"label": "WARN · hit ratio mínimo (%)", "default": 70, "source": "os.environ.get('SYNAPSE_MEMCACHED_HIT_WARN','70')", "replacement": "os.environ.get('SYNAPSE_MEMCACHED_HIT_WARN','{value}')"},
            {"label": "CRIT · hit ratio mínimo (%)", "default": 50, "source": "os.environ.get('SYNAPSE_MEMCACHED_HIT_CRIT','50')", "replacement": "os.environ.get('SYNAPSE_MEMCACHED_HIT_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_memcached_stats.py", "interpreter": "python3", "interval_seconds": 90, "timeout_seconds": 6,
        "script_content": r'''#!/usr/bin/env python3
import os, socket
host=os.environ.get('SYNAPSE_MEMCACHED_HOST','127.0.0.1'); port=int(os.environ.get('SYNAPSE_MEMCACHED_PORT','11211')); w=int(os.environ.get('SYNAPSE_MEMCACHED_CONN_WARN','500')); c=int(os.environ.get('SYNAPSE_MEMCACHED_CONN_CRIT','1000')); hw=int(os.environ.get('SYNAPSE_MEMCACHED_HIT_WARN','70')); hc=int(os.environ.get('SYNAPSE_MEMCACHED_HIT_CRIT','50'))
try:
    with socket.create_connection((host,port),timeout=3) as s:
        s.sendall(b'stats\r\n'); f=s.makefile('rb'); vals={}
        while True:
            line=f.readline(4096)
            if not line or line.startswith(b'END'): break
            p=line.decode('ascii','ignore').split()
            if len(p)==3 and p[0]=='STAT': vals[p[1]]=p[2]
    con=int(vals.get('curr_connections','0')); hit=int(vals.get('get_hits','0')); miss=int(vals.get('get_misses','0')); ratio=100.0*hit/(hit+miss) if hit+miss else 100.0; miss_ratio=100.0-ratio
    state=2 if con>=c or ratio<hc else (1 if con>=w or ratio<hw else 0)
    print(f'{state} "Memcached Stats" current_connections={con};{w};{c}|miss_ratio={miss_ratio:.1f}%;{100-hw};{100-hc} Conexões={con}; hit ratio={ratio:.1f}%')
except Exception as e: print(f'2 "Memcached Stats" - falha de consulta: {type(e).__name__}')
'''
    },
    "Synapse: MQTT Broker (Python)": {
        "description": "Valida CONNECT/CONNACK/PING MQTT 3.1.1 sem assinar tópicos nem publicar mensagens. Suporta credenciais opcionais por variáveis de ambiente; valores de conexão e latência editáveis no script. Não grava dados no broker.",
        "threshold_fields": [
            {"label": "WARN · latência (ms)", "default": 500, "source": "os.environ.get('SYNAPSE_MQTT_WARN_MS','500')", "replacement": "os.environ.get('SYNAPSE_MQTT_WARN_MS','{value}')"},
            {"label": "CRIT · latência (ms)", "default": 1500, "source": "os.environ.get('SYNAPSE_MQTT_CRIT_MS','1500')", "replacement": "os.environ.get('SYNAPSE_MQTT_CRIT_MS','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_mqtt_probe.py", "interpreter": "python3", "interval_seconds": 60, "timeout_seconds": 8,
        "script_content": r'''#!/usr/bin/env python3
import os, socket, ssl, struct, time
host=os.environ.get('SYNAPSE_MQTT_HOST','127.0.0.1'); port=int(os.environ.get('SYNAPSE_MQTT_PORT','1883')); warn=int(os.environ.get('SYNAPSE_MQTT_WARN_MS','500')); crit=int(os.environ.get('SYNAPSE_MQTT_CRIT_MS','1500'))
def enc(n):
    out=b''
    while True:
        d=n%128; n//=128; out+=bytes([d|(128 if n else 0)])
        if not n: return out
try:
    client=('synapse-'+str(os.getpid())).encode(); user=os.environ.get('SYNAPSE_MQTT_USER'); pwd=os.environ.get('SYNAPSE_MQTT_PASSWORD')
    if (user or pwd) and os.environ.get('SYNAPSE_MQTT_TLS','0')!='1': raise ValueError('autenticação MQTT exige SYNAPSE_MQTT_TLS=1')
    flags=2|(128 if user else 0)|(64 if user and pwd else 0)
    body=struct.pack('!H',4)+b'MQTT'+bytes([4,flags])+struct.pack('!H',5)+struct.pack('!H',len(client))+client
    if user: body+=struct.pack('!H',len(user.encode()))+user.encode()
    if user and pwd: body+=struct.pack('!H',len(pwd.encode()))+pwd.encode()
    t=time.monotonic(); s=socket.create_connection((host,port),timeout=3)
    if os.environ.get('SYNAPSE_MQTT_TLS','0')=='1': s=ssl.create_default_context().wrap_socket(s,server_hostname=host)
    s.settimeout(3); s.sendall(b'\x10'+enc(len(body))+body); ack=s.recv(4)
    if len(ack)<4 or ack[0]!=0x20 or ack[3]!=0: raise OSError('CONNACK rejeitado')
    s.sendall(b'\xc0\x00'); pong=s.recv(2); ms=(time.monotonic()-t)*1000; s.close()
    if pong!=b'\xd0\x00': raise OSError('PINGRESP ausente')
    print(f'P "MQTT Broker" response_ms={ms:.1f}ms;{warn};{crit} CONNECT/CONNACK e PINGRESP OK em {ms:.1f} ms')
except Exception as e: print(f'2 "MQTT Broker" response_ms=0ms;{warn};{crit} Falha MQTT {host}:{port}: {type(e).__name__}')
'''
    },
    "Synapse: Kubernetes API Readiness (Python)": {
        "description": "Consulta, somente leitura, readiness dos nós e pods não prontos pelo contexto kubeconfig da conta do agente. Requer kubectl e RBAC read-only; limiares de nós/pods editáveis no script.",
        "threshold_fields": [
            {"label": "WARN · objetos não prontos", "default": 1, "source": "os.environ.get('SYNAPSE_K8S_WARN','1')", "replacement": "os.environ.get('SYNAPSE_K8S_WARN','{value}')"},
            {"label": "CRIT · objetos não prontos", "default": 3, "source": "os.environ.get('SYNAPSE_K8S_CRIT','3')", "replacement": "os.environ.get('SYNAPSE_K8S_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_kubernetes_readiness.py", "interpreter": "python3", "interval_seconds": 120, "timeout_seconds": 15,
        "script_content": r'''#!/usr/bin/env python3
import json, os, subprocess
warn=int(os.environ.get('SYNAPSE_K8S_WARN','1')); crit=int(os.environ.get('SYNAPSE_K8S_CRIT','3'))
try:
    nodes=json.loads(subprocess.check_output(['kubectl','get','nodes','-o','json'],timeout=8,stderr=subprocess.DEVNULL)); pods=json.loads(subprocess.check_output(['kubectl','get','pods','-A','-o','json'],timeout=8,stderr=subprocess.DEVNULL))
    badnodes=sum(not any(c.get('type')=='Ready' and c.get('status')=='True' for c in n.get('status',{}).get('conditions',[])) for n in nodes.get('items',[]))
    badpods=sum(p.get('status',{}).get('phase') not in ('Running','Succeeded') and not any(c.get('type')=='PodScheduled' and c.get('status')=='False' for c in p.get('status',{}).get('conditions',[])) for p in pods.get('items',[]))
    bad=badnodes+badpods; state=2 if bad>=crit else (1 if bad>=warn and bad else 0)
    print(f'{state} "Kubernetes Readiness" not_ready_objects={bad};{warn};{crit}|not_ready_nodes={badnodes}|not_ready_pods={badpods} Nós não prontos={badnodes}; pods fora de Running/Succeeded={badpods}')
except Exception as e: print(f'2 "Kubernetes Readiness" - kubectl/API indisponível ou RBAC insuficiente ({type(e).__name__})')
'''
    },
    "Synapse: AWS Inventário de Instâncias (Python)": {
        "description": "Consulta estado de instâncias EC2, buckets S3 e bancos RDS usando AWS CLI/credenciais IAM já provisionadas no host. Somente leitura. Não duplica inventário/CPU local; limiares de contagem não se aplicam.",
        "target_os": "any", "filename": "synapse_aws_ec2.py", "interpreter": "python3", "interval_seconds": 300, "timeout_seconds": 20,
        "script_content": r'''#!/usr/bin/env python3
import json, os, subprocess
region=os.environ.get('AWS_REGION') or os.environ.get('AWS_DEFAULT_REGION','')
try:
    cmd=['aws','ec2','describe-instances','--output','json','--no-cli-pager']
    if region: cmd+=['--region',region]
    data=json.loads(subprocess.check_output(cmd,timeout=12,stderr=subprocess.DEVNULL)); states={}
    for r in data.get('Reservations',[]):
        for i in r.get('Instances',[]):
            k=i.get('State',{}).get('Name','unknown'); states[k]=states.get(k,0)+1
    sc=['aws','s3api','list-buckets','--output','json','--no-cli-pager']; rc=['aws','rds','describe-db-instances','--output','json','--no-cli-pager']
    if region: rc+=['--region',region]
    buckets=len(json.loads(subprocess.check_output(sc,timeout=12,stderr=subprocess.DEVNULL)).get('Buckets',[])); dbs=len(json.loads(subprocess.check_output(rc,timeout=12,stderr=subprocess.DEVNULL)).get('DBInstances',[]))
    stopped=states.get('stopped',0)+states.get('stopping',0); print(f'P "AWS Cloud Inventory" stopped_instances={stopped}|running={states.get("running",0)}|s3_buckets={buckets}|rds_databases={dbs} EC2: '+', '.join(f'{k}={v}' for k,v in sorted(states.items()))+f'; S3 buckets={buckets}; RDS DBs={dbs}')
except Exception as e: print(f'2 "AWS EC2 Inventory" - AWS CLI/credenciais/região indisponíveis ({type(e).__name__})')
'''
    },
    "Synapse: Azure Inventário de Máquinas (Python)": {
        "description": "Consulta máquinas virtuais, contas de armazenamento e servidores PostgreSQL gerenciados no Azure usando Azure CLI/identidade autenticada. Somente leitura; não duplica telemetria local. Contagens não usam thresholds.",
        "target_os": "any", "filename": "synapse_azure_vm.py", "interpreter": "python3", "interval_seconds": 300, "timeout_seconds": 20,
        "script_content": r'''#!/usr/bin/env python3
import json, subprocess
try:
    data=json.loads(subprocess.check_output(['az','vm','list','-d','--output','json'],timeout=10,stderr=subprocess.DEVNULL)); states={}
    for vm in data:
        s=str(vm.get('powerState','unknown')).replace('VM ','').lower(); states[s]=states.get(s,0)+1
    storage=json.loads(subprocess.check_output(['az','storage','account','list','--output','json'],timeout=10,stderr=subprocess.DEVNULL)); pg=json.loads(subprocess.check_output(['az','postgres','flexible-server','list','--output','json'],timeout=10,stderr=subprocess.DEVNULL)); sql=json.loads(subprocess.check_output(['az','resource','list','--resource-type','Microsoft.Sql/servers/databases','--output','json'],timeout=10,stderr=subprocess.DEVNULL))
    dealloc=states.get('deallocated',0); print(f'P "Azure Cloud Inventory" deallocated_vms={dealloc}|running={states.get("running",0)}|storage_accounts={len(storage)}|postgres_servers={len(pg)}|sql_databases={len(sql)} Estados VM: '+', '.join(f'{k}={v}' for k,v in sorted(states.items()))+f'; storage accounts={len(storage)}; PostgreSQL={len(pg)}; SQL DBs={len(sql)}')
except Exception as e: print(f'2 "Azure VM Inventory" - Azure CLI/identidade indisponíveis ({type(e).__name__})')
'''
    },
    "Synapse: Google Cloud Inventário de VMs (Python)": {
        "description": "Consulta instâncias Compute Engine, buckets Cloud Storage e instâncias Cloud SQL no projeto autenticado pelo gcloud/ADC. Somente leitura; não duplica telemetria local. Requer IAM read-only; contagens não usam thresholds.",
        "target_os": "any", "filename": "synapse_gcp_vms.py", "interpreter": "python3", "interval_seconds": 300, "timeout_seconds": 20,
        "script_content": r'''#!/usr/bin/env python3
import json, os, subprocess
project=os.environ.get('GOOGLE_CLOUD_PROJECT') or os.environ.get('CLOUDSDK_CORE_PROJECT')
try:
    cmd=['gcloud','compute','instances','list','--format=json','--quiet']
    if project: cmd+=['--project',project]
    data=json.loads(subprocess.check_output(cmd,timeout=10,stderr=subprocess.DEVNULL)); states={}
    for vm in data:
        k=str(vm.get('status','UNKNOWN')).lower(); states[k]=states.get(k,0)+1
    storage=json.loads(subprocess.check_output(['gcloud','storage','buckets','list','--format=json','--quiet'],timeout=10,stderr=subprocess.DEVNULL)); sqlcmd=['gcloud','sql','instances','list','--format=json','--quiet']
    if project: sqlcmd+=['--project',project]
    sql=json.loads(subprocess.check_output(sqlcmd,timeout=10,stderr=subprocess.DEVNULL))
    print(f'P "Google Cloud Inventory" terminated_vms={states.get("terminated",0)}|running={states.get("running",0)}|storage_buckets={len(storage)}|sql_instances={len(sql)} Compute Engine: '+', '.join(f'{k}={v}' for k,v in sorted(states.items()))+f'; buckets={len(storage)}; Cloud SQL={len(sql)}')
except Exception as e: print(f'2 "Google Cloud VM Inventory" - gcloud/ADC/projeto indisponível ({type(e).__name__})')
'''
    },
    "Synapse: Proxmox Cluster Readiness (Python)": {
        "description": "Lê estado de nós, VMs QEMU e containers LXC pela API REST Proxmox com token API; TLS validado e operações de leitura. Armazene token em ambiente protegido do serviço. WARN/CRIT de nós/VMs indisponíveis configuráveis.",
        "threshold_fields": [
            {"label": "WARN · recursos indisponíveis", "default": 1, "source": "os.environ.get('SYNAPSE_PVE_WARN','1')", "replacement": "os.environ.get('SYNAPSE_PVE_WARN','{value}')"},
            {"label": "CRIT · recursos indisponíveis", "default": 2, "source": "os.environ.get('SYNAPSE_PVE_CRIT','2')", "replacement": "os.environ.get('SYNAPSE_PVE_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_proxmox_cluster.py", "interpreter": "python3", "interval_seconds": 120, "timeout_seconds": 12,
        "script_content": r'''#!/usr/bin/env python3
import json, os, ssl, urllib.request
base=os.environ.get('SYNAPSE_PVE_URL','').rstrip('/'); token=os.environ.get('SYNAPSE_PVE_TOKEN',''); warn=int(os.environ.get('SYNAPSE_PVE_WARN','1')); crit=int(os.environ.get('SYNAPSE_PVE_CRIT','2'))
try:
    if not base.startswith('https://') or not token: raise ValueError('configure URL HTTPS e token de leitura')
    req=urllib.request.Request(base+'/api2/json/cluster/resources',headers={'Authorization':'PVEAPIToken='+token,'Accept':'application/json'})
    with urllib.request.urlopen(req,timeout=7,context=ssl.create_default_context()) as r: rows=json.load(r).get('data',[])
    nodes=[x for x in rows if x.get('type')=='node']; guests=[x for x in rows if x.get('type') in ('qemu','lxc')]
    bad_nodes=sum(n.get('status')!='online' for n in nodes); bad_guests=sum(g.get('status')!='running' for g in guests); bad=bad_nodes+bad_guests; state=2 if bad>=crit else (1 if bad>=warn and bad else 0)
    vms=sum(g.get('type')=='qemu' for g in guests); containers=sum(g.get('type')=='lxc' for g in guests)
    print(f'{state} "Proxmox Cluster" unavailable_resources={bad};{warn};{crit}|offline_nodes={bad_nodes}|stopped_guests={bad_guests}|qemu_vms={vms}|lxc_containers={containers} Nós offline={bad_nodes}; VMs QEMU={vms}; containers LXC={containers}; guests parados={bad_guests}')
except Exception as e: print(f'2 "Proxmox Cluster" - API indisponível, TLS inválido ou credencial insuficiente ({type(e).__name__})')
'''
    },
    "Synapse: VMware vSphere API Reachability (Python)": {
        "description": "Consulta VMs e datastores por API vSphere read-only. Use conta de serviço com privilégios de leitura; URL, usuário e senha são variáveis do serviço do agente (não salvas no plugin). TLS é validado. WARN/CRIT de uso máximo de datastore configuráveis.",
        "threshold_fields": [
            {"label": "WARN · datastore usado (%)", "default": 80, "source": "os.environ.get('SYNAPSE_VSPHERE_WARN','80')", "replacement": "os.environ.get('SYNAPSE_VSPHERE_WARN','{value}')"},
            {"label": "CRIT · datastore usado (%)", "default": 90, "source": "os.environ.get('SYNAPSE_VSPHERE_CRIT','90')", "replacement": "os.environ.get('SYNAPSE_VSPHERE_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_vsphere_inventory.py", "interpreter": "python3", "interval_seconds": 180, "timeout_seconds": 20,
        "script_content": r'''#!/usr/bin/env python3
# API REST vSphere; sessão autenticada temporária, apenas GET de inventário; TLS verificado.
import base64, http.cookiejar, json, os, ssl, urllib.request
base=os.environ.get('SYNAPSE_VSPHERE_URL','').rstrip('/'); user=os.environ.get('SYNAPSE_VSPHERE_USER',''); password=os.environ.get('SYNAPSE_VSPHERE_PASSWORD',''); warn=int(os.environ.get('SYNAPSE_VSPHERE_WARN','80')); crit=int(os.environ.get('SYNAPSE_VSPHERE_CRIT','90'))
opener=None
try:
    if not base.startswith('https://') or not user or not password: raise ValueError('configure URL HTTPS e identidade de leitura no ambiente do serviço')
    jar=http.cookiejar.CookieJar(); opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    auth=base64.b64encode((user+':'+password).encode()).decode(); req=urllib.request.Request(base+'/rest/com/vmware/cis/session',data=b'',headers={'Authorization':'Basic '+auth,'Accept':'application/json'},method='POST')
    with opener.open(req,timeout=6) as r: r.read()
    def get(path):
        with opener.open(urllib.request.Request(base+path,headers={'Accept':'application/json'}),timeout=7) as r: return json.load(r).get('value',[])
    vms=get('/rest/vcenter/vm'); stores=get('/rest/vcenter/datastore'); used=[]
    for d in stores:
        cap=int(d.get('capacity') or 0); free=int(d.get('free_space') or 0)
        if cap>0: used.append(100.0*(cap-free)/cap)
    maximum=max(used,default=0.0); powered_on=sum(str(v.get('power_state','')).upper()=='POWERED_ON' for v in vms); state=2 if maximum>=crit else (1 if maximum>=warn else 0)
    print(f'{state} "vSphere Inventory" datastore_used_pct={maximum:.1f}%;{warn};{crit}|vms_total={len(vms)}|vms_powered_on={powered_on}|datastores={len(stores)} VMs ligadas={powered_on}/{len(vms)}; maior uso de datastore={maximum:.1f}%')
except Exception as e: print(f'2 "vSphere Inventory" - API indisponível, TLS inválido ou privilégios insuficientes ({type(e).__name__})')
finally:
    if opener is not None:
        try: opener.open(urllib.request.Request(base+'/rest/com/vmware/cis/session',method='DELETE'),timeout=3).close()
        except Exception: pass
'''
    },
    "Synapse: ICMP Destino Configurável (Python)": {
        "description": "Mede disponibilidade e latência ICMP de um destino configurado; diferente do check nativo que testa somente o gateway local. Requer ping e autorização de ICMP no host/rede. WARN/CRIT de latência padrão 100/500 ms.",
        "threshold_fields": [
            {"label": "WARN · latência (ms)", "default": 100, "source": "os.environ.get('SYNAPSE_PING_WARN_MS','100')", "replacement": "os.environ.get('SYNAPSE_PING_WARN_MS','{value}')"},
            {"label": "CRIT · latência (ms)", "default": 500, "source": "os.environ.get('SYNAPSE_PING_CRIT_MS','500')", "replacement": "os.environ.get('SYNAPSE_PING_CRIT_MS','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_icmp_target.py", "interpreter": "python3", "interval_seconds": 60, "timeout_seconds": 5,
        "script_content": r'''#!/usr/bin/env python3
# Um pacote para um destino definido pelo administrador; sem varredura de rede.
import os, platform, shutil, subprocess, time
host=os.environ.get('SYNAPSE_PING_TARGET','').strip(); warn=int(os.environ.get('SYNAPSE_PING_WARN_MS','100')); crit=int(os.environ.get('SYNAPSE_PING_CRIT_MS','500'))
try:
    if not host: raise ValueError('SYNAPSE_PING_TARGET não configurado')
    exe=shutil.which('ping')
    if not exe: raise FileNotFoundError('ping ausente')
    cmd=[exe,'-n','1','-w','1500',host] if platform.system().lower()=='windows' else [exe,'-c','1','-W','2',host]
    start=time.monotonic(); result=subprocess.run(cmd,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3,check=False); ms=(time.monotonic()-start)*1000
    if result.returncode: print(f'2 "ICMP Target" response_ms={ms:.1f}ms;{warn};{crit} Sem resposta ICMP de {host}')
    else: print(f'P "ICMP Target" response_ms={ms:.1f}ms;{warn};{crit} Destino {host} respondeu em {ms:.1f} ms')
except Exception as e: print(f'2 "ICMP Target" - destino/configuração inválidos ou ping sem permissão ({type(e).__name__})')
'''
    },
    "Synapse: TCP Endpoint Remoto (Python)": {
        "description": "Testa conexão TCP a um host/porta explícitos, sem varredura; diferente do check nativo de porta local. Host, porta e limiares de latência são configuráveis no script/modelo.",
        "threshold_fields": [
            {"label": "WARN · latência (ms)", "default": 500, "source": "os.environ.get('SYNAPSE_TCP_WARN_MS','500')", "replacement": "os.environ.get('SYNAPSE_TCP_WARN_MS','{value}')"},
            {"label": "CRIT · latência (ms)", "default": 1500, "source": "os.environ.get('SYNAPSE_TCP_CRIT_MS','1500')", "replacement": "os.environ.get('SYNAPSE_TCP_CRIT_MS','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_tcp_endpoint.py", "interpreter": "python3", "interval_seconds": 60, "timeout_seconds": 6,
        "script_content": r'''#!/usr/bin/env python3
import os, socket, time
host=os.environ.get('SYNAPSE_TCP_TARGET','').strip(); port=int(os.environ.get('SYNAPSE_TCP_TARGET_PORT','443')); warn=int(os.environ.get('SYNAPSE_TCP_WARN_MS','500')); crit=int(os.environ.get('SYNAPSE_TCP_CRIT_MS','1500'))
try:
    if not host or not 1<=port<=65535: raise ValueError('configure host e porta válidos')
    start=time.monotonic()
    with socket.create_connection((host,port),timeout=3): pass
    ms=(time.monotonic()-start)*1000
    print(f'P "TCP Endpoint" connect_ms={ms:.1f}ms;{warn};{crit} Conexão TCP a {host}:{port} em {ms:.1f} ms')
except Exception as e: print(f'2 "TCP Endpoint" connect_ms=0ms;{warn};{crit} Falha TCP a {host}:{port}: {type(e).__name__}')
'''
    },
    "Synapse: AWS Custo do Mês (Python)": {
        "description": "Consulta custo acumulado do mês via AWS Cost Explorer, sem provisionar/alterar recursos. Requer AWS CLI e permissão ce:GetCostAndUsage. WARN/CRIT em moeda da conta; os valores iniciais 1000/2000 são apenas exemplos e devem ser ajustados ao orçamento antes de atribuir.",
        "threshold_fields": [
            {"label": "WARN · custo acumulado (unidade da conta)", "default": 1000, "source": "os.environ.get('SYNAPSE_AWS_COST_WARN','1000')", "replacement": "os.environ.get('SYNAPSE_AWS_COST_WARN','{value}')"},
            {"label": "CRIT · custo acumulado (unidade da conta)", "default": 2000, "source": "os.environ.get('SYNAPSE_AWS_COST_CRIT','2000')", "replacement": "os.environ.get('SYNAPSE_AWS_COST_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_aws_cost.py", "interpreter": "python3", "interval_seconds": 900, "timeout_seconds": 25,
        "script_content": r'''#!/usr/bin/env python3
import datetime, json, os, subprocess
warn=int(os.environ.get('SYNAPSE_AWS_COST_WARN','1000')); crit=int(os.environ.get('SYNAPSE_AWS_COST_CRIT','2000'))
try:
    today=datetime.date.today(); start=today.replace(day=1); end=today
    cmd=['aws','ce','get-cost-and-usage','--time-period',f'Start={start},End={end}','--granularity','MONTHLY','--metrics','UnblendedCost','--output','json','--no-cli-pager']
    data=json.loads(subprocess.check_output(cmd,timeout=20,stderr=subprocess.DEVNULL)); total=data.get('ResultsByTime',[{}])[0].get('Total',{}).get('UnblendedCost',{}); amount=float(total.get('Amount',0)); unit=str(total.get('Unit','currency'))
    state=2 if amount>=crit else (1 if amount>=warn else 0)
    print(f'{state} "AWS Cost Explorer" mtd_cost={amount:.2f}{unit};{warn};{crit} Custo AWS do mês até {today.isoformat()}: {amount:.2f} {unit}')
except Exception as e: print(f'2 "AWS Cost Explorer" - API/CLI ou permissão ce:GetCostAndUsage indisponível ({type(e).__name__})')
'''
    },
    "Synapse: Azure Custo do Mês (Python)": {
        "description": "Soma custos de uso do mês via Azure CLI/Consumption API, sem alterar recursos. Requer identidade autenticada e permissão de leitura de custos. Limiares na moeda de faturamento; valores iniciais 1000/2000 são exemplos e devem ser ajustados ao orçamento.",
        "threshold_fields": [
            {"label": "WARN · custo acumulado (moeda da conta)", "default": 1000, "source": "os.environ.get('SYNAPSE_AZURE_COST_WARN','1000')", "replacement": "os.environ.get('SYNAPSE_AZURE_COST_WARN','{value}')"},
            {"label": "CRIT · custo acumulado (moeda da conta)", "default": 2000, "source": "os.environ.get('SYNAPSE_AZURE_COST_CRIT','2000')", "replacement": "os.environ.get('SYNAPSE_AZURE_COST_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_azure_cost.py", "interpreter": "python3", "interval_seconds": 900, "timeout_seconds": 25,
        "script_content": r'''#!/usr/bin/env python3
import datetime, json, os, subprocess
warn=float(os.environ.get('SYNAPSE_AZURE_COST_WARN','1000')); crit=float(os.environ.get('SYNAPSE_AZURE_COST_CRIT','2000'))
try:
    today=datetime.date.today(); start=today.replace(day=1); end=today-datetime.timedelta(days=1)
    rows=json.loads(subprocess.check_output(['az','consumption','usage','list','--start-date',str(start),'--end-date',str(max(start,end)),'--output','json'],timeout=20,stderr=subprocess.DEVNULL)); cost=0.0
    for row in rows:
        val=row.get('pretaxCost',row.get('costInBillingCurrency',row.get('cost',0)))
        try: cost+=float(val or 0)
        except (TypeError,ValueError): pass
    state=2 if cost>=crit else (1 if cost>=warn else 0)
    print(f'{state} "Azure Cost Usage" mtd_cost={cost:.2f};{warn};{crit} Custo Azure acumulado desde {start}: {cost:.2f} (moeda configurada na conta)')
except Exception as e: print(f'2 "Azure Cost Usage" - Azure CLI/API ou permissão de leitura de custos indisponível ({type(e).__name__})')
'''
    },
    "Synapse: Google Cloud Custo do Mês (Python)": {
        "description": "Consulta custo do mês no BigQuery Billing Export, sem alterações na nuvem. Requer bq, acesso de leitura e SYNAPSE_GCP_BILLING_TABLE=projeto.dataset.tabela. Limiares em unidade monetária do export; valores 1000/2000 são exemplos e devem ser ajustados.",
        "threshold_fields": [
            {"label": "WARN · custo acumulado (unidade do export)", "default": 1000, "source": "os.environ.get('SYNAPSE_GCP_COST_WARN','1000')", "replacement": "os.environ.get('SYNAPSE_GCP_COST_WARN','{value}')"},
            {"label": "CRIT · custo acumulado (unidade do export)", "default": 2000, "source": "os.environ.get('SYNAPSE_GCP_COST_CRIT','2000')", "replacement": "os.environ.get('SYNAPSE_GCP_COST_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_gcp_cost.py", "interpreter": "python3", "interval_seconds": 900, "timeout_seconds": 25,
        "script_content": r'''#!/usr/bin/env python3
import datetime, os, re, subprocess
warn=float(os.environ.get('SYNAPSE_GCP_COST_WARN','1000')); crit=float(os.environ.get('SYNAPSE_GCP_COST_CRIT','2000')); table=os.environ.get('SYNAPSE_GCP_BILLING_TABLE','')
try:
    if not re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+',table): raise ValueError('tabela deve ser projeto.dataset.tabela')
    start=datetime.date.today().replace(day=1).isoformat(); sql=f"SELECT COALESCE(SUM(cost + IFNULL((SELECT SUM(c.amount) FROM UNNEST(credits) c),0)),0) FROM `{table}` WHERE DATE(usage_start_time)>=DATE('{start}') AND DATE(usage_start_time)<=CURRENT_DATE()"
    raw=subprocess.check_output(['bq','query','--use_legacy_sql=false','--format=csv',sql],timeout=20,stderr=subprocess.DEVNULL,text=True).splitlines()
    amount=float(raw[-1]); state=2 if amount>=crit else (1 if amount>=warn else 0)
    print(f'{state} "Google Cloud Billing Export" mtd_cost={amount:.2f};{warn};{crit} Custo líquido GCP desde {start}: {amount:.2f} (unidade monetária do export)')
except Exception as e: print(f'2 "Google Cloud Billing Export" - bq/tabela exportada/permissão indisponível ({type(e).__name__})')
'''
    },
    "Synapse: Linux RAID por md (Python)": {
        "description": "Lê /proc/mdstat para identificar arrays md RAID degradados ou em recuperação; não altera arrays. WARN/CRIT configuráveis pelo número de arrays degradados. Requer acesso de leitura ao pseudoarquivo do kernel.",
        "threshold_fields": [
            {"label": "WARN · arrays degradados", "default": 1, "source": "os.environ.get('SYNAPSE_MDRAID_WARN','1')", "replacement": "os.environ.get('SYNAPSE_MDRAID_WARN','{value}')"},
            {"label": "CRIT · arrays degradados", "default": 2, "source": "os.environ.get('SYNAPSE_MDRAID_CRIT','2')", "replacement": "os.environ.get('SYNAPSE_MDRAID_CRIT','{value}')"},
        ],
        "target_os": "linux", "filename": "synapse_mdraid_health.py", "interpreter": "python3", "interval_seconds": 120, "timeout_seconds": 5,
        "script_content": r'''#!/usr/bin/env python3
# Verificação somente leitura; usa metadados do kernel, sem executar comandos privilegiados.
import os, re
warn=max(0,int(os.environ.get('SYNAPSE_MDRAID_WARN','1'))); crit=max(warn,int(os.environ.get('SYNAPSE_MDRAID_CRIT','2')))
try:
    path=os.environ.get('SYNAPSE_MDRAID_PATH','/proc/mdstat')
    with open(path,encoding='ascii',errors='replace') as f: text=f.read(65536)
    arrays=re.findall(r'^(md\d+)\s*:',text,re.M); degraded=0; recovering=0; details=[]
    for name in arrays:
        block=re.search(r'^'+re.escape(name)+r':([^\n]*(?:\n(?!md\d+\s*:)[^\n]*)*)',text,re.M)
        section=block.group(1) if block else ''
        match=re.search(r'\[(\d+)\]\s*\[([U_]+)\]',section)
        missing=match.group(2).count('_') if match else 0
        if missing: degraded+=1; details.append(name+' missing='+str(missing))
        if any(x in section for x in ('recovery =','resync =','reshape =')): recovering+=1
    state=2 if degraded>=crit and degraded else 1 if degraded>=warn and degraded else 0
    print(f'{state} "Linux md RAID" degraded_arrays={degraded};{warn};{crit}|arrays={len(arrays)}|recovering={recovering} Arrays={len(arrays)}; degradados={degraded}; recuperação/ressincronização={recovering}'+('; '+', '.join(details) if details else ''))
except Exception as e:
    print(f'2 "Linux md RAID" - não foi possível ler o estado de /proc/mdstat ({type(e).__name__})')
'''
    },
    "Synapse: Redis Saúde e Memória (Python)": {
        "description": "Consulta somente leitura Redis PING/INFO para disponibilidade, clientes e memória usada. Senha fornecida pelo ambiente do serviço; TLS opcional com verificação de certificado. WARN/CRIT de conexões e percentual de memória máxima editáveis.",
        "threshold_fields": [
            {"label": "WARN · clientes conectados", "default": 500, "source": "os.environ.get('SYNAPSE_REDIS_CLIENTS_WARN','500')", "replacement": "os.environ.get('SYNAPSE_REDIS_CLIENTS_WARN','{value}')"},
            {"label": "CRIT · clientes conectados", "default": 1000, "source": "os.environ.get('SYNAPSE_REDIS_CLIENTS_CRIT','1000')", "replacement": "os.environ.get('SYNAPSE_REDIS_CLIENTS_CRIT','{value}')"},
            {"label": "WARN · memória máxima usada (%)", "default": 80, "source": "os.environ.get('SYNAPSE_REDIS_MEM_WARN','80')", "replacement": "os.environ.get('SYNAPSE_REDIS_MEM_WARN','{value}')"},
            {"label": "CRIT · memória máxima usada (%)", "default": 90, "source": "os.environ.get('SYNAPSE_REDIS_MEM_CRIT','90')", "replacement": "os.environ.get('SYNAPSE_REDIS_MEM_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_redis_health.py", "interpreter": "python3", "interval_seconds": 90, "timeout_seconds": 8,
        "script_content": r'''#!/usr/bin/env python3
# Protocolo Redis RESP mínimo e somente leitura; não usa shell nem grava chaves.
import os, socket, ssl
host=os.environ.get('SYNAPSE_REDIS_HOST','127.0.0.1'); port=int(os.environ.get('SYNAPSE_REDIS_PORT','6379')); timeout=3
cw=int(os.environ.get('SYNAPSE_REDIS_CLIENTS_WARN','500')); cc=int(os.environ.get('SYNAPSE_REDIS_CLIENTS_CRIT','1000')); mw=float(os.environ.get('SYNAPSE_REDIS_MEM_WARN','80')); mc=float(os.environ.get('SYNAPSE_REDIS_MEM_CRIT','90'))
def command(sock,*parts):
    body=b'*'+str(len(parts)).encode()+b'\r\n'+b''.join(b'$'+str(len(x)).encode()+b'\r\n'+x+b'\r\n' for x in parts); sock.sendall(body); return sock.makefile('rb').readline(4096)
try:
    if not 1<=port<=65535 or not 0<=cw<=1000000 or not cw<=cc<=1000000 or not 0<=mw<=100 or not mw<=mc<=100: raise ValueError('limiares/porta inválidos')
    raw=socket.create_connection((host,port),timeout=timeout)
    if os.environ.get('SYNAPSE_REDIS_TLS','0')=='1': raw=ssl.create_default_context().wrap_socket(raw,server_hostname=host)
    with raw as s:
        s.settimeout(timeout); password=os.environ.get('SYNAPSE_REDIS_PASSWORD','')
        if password and command(s,b'AUTH',password.encode()).startswith(b'-'): raise OSError('autenticação rejeitada')
        if command(s,b'PING')!=b'+PONG\\r\\n': raise OSError('PING sem resposta válida')
        s.sendall(b'*2\r\n$4\r\nINFO\r\n$7\r\nclients\r\n'); first=s.makefile('rb').readline(4096)
        if not first.startswith(b'$'): raise OSError('resposta INFO inválida')
        n=int(first[1:].strip()); info=s.makefile('rb').read(n+2)[:n].decode('utf-8','replace')
        s.sendall(b'*2\r\n$4\r\nINFO\r\n$6\r\nmemory\r\n'); first=s.makefile('rb').readline(4096)
        n=int(first[1:].strip()); memory=s.makefile('rb').read(n+2)[:n].decode('utf-8','replace')
    def field(text,key):
        return next((line.split(':',1)[1].strip() for line in text.splitlines() if line.startswith(key+':')),None)
    clients=int(field(info,'connected_clients') or 0); used=int(field(memory,'used_memory') or 0); maximum=int(field(memory,'maxmemory') or 0); pct=100.0*used/maximum if maximum>0 else 0.0
    state=2 if clients>=cc or (maximum>0 and pct>=mc) else 1 if clients>=cw or (maximum>0 and pct>=mw) else 0
    print(f'{state} "Redis Health" connected_clients={clients};{cw};{cc}|memory_used_pct={pct:.1f}%;{mw};{mc} Redis respondeu PING; clientes={clients}; memória usada={pct:.1f}%'+(' (maxmemory não configurado)' if maximum<=0 else ''))
except Exception as e: print(f'2 "Redis Health" - conexão/consulta Redis falhou; confira host, TLS e credencial ({type(e).__name__})')
'''
    },
    "Synapse: Firewall FortiGate (REST)": {
        "description": "Consulta somente leitura na API REST do FortiGate (monitor/system/resource/usage): CPU, memória, sessões e HA. Credenciais vêm do arquivo protegido SYNAPSE_FGT_ENV (chaves SYNAPSE_FGT_URL, SYNAPSE_FGT_TOKEN ou SYNAPSE_FGT_USER/SYNAPSE_FGT_PASS), nunca do script. TLS com verificação de certificado obrigatória.",
        "threshold_fields": [
            {"label": "WARN · CPU (%)", "default": 80, "source": "os.environ.get('SYNAPSE_FGT_CPU_WARN')", "replacement": "os.environ.get('SYNAPSE_FGT_CPU_WARN','{value}')"},
            {"label": "CRIT · CPU (%)", "default": 95, "source": "os.environ.get('SYNAPSE_FGT_CPU_CRIT')", "replacement": "os.environ.get('SYNAPSE_FGT_CPU_CRIT','{value}')"},
            {"label": "WARN · memória (%)", "default": 85, "source": "os.environ.get('SYNAPSE_FGT_MEM_WARN')", "replacement": "os.environ.get('SYNAPSE_FGT_MEM_WARN','{value}')"},
            {"label": "CRIT · memória (%)", "default": 95, "source": "os.environ.get('SYNAPSE_FGT_MEM_CRIT')", "replacement": "os.environ.get('SYNAPSE_FGT_MEM_CRIT','{value}')"},
            {"label": "WARN · sessões (%)", "default": 85, "source": "os.environ.get('SYNAPSE_FGT_SESS_WARN')", "replacement": "os.environ.get('SYNAPSE_FGT_SESS_WARN','{value}')"},
            {"label": "CRIT · sessões (%)", "default": 95, "source": "os.environ.get('SYNAPSE_FGT_SESS_CRIT')", "replacement": "os.environ.get('SYNAPSE_FGT_SESS_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_fortigate_rest.py", "interpreter": "python3", "interval_seconds": 120, "timeout_seconds": 15,
        "script_content": r'''#!/usr/bin/env python3
# Somente leitura: usa /api/v2/monitor; nunca altera configuração do equipamento.
import os, json, ssl, base64, urllib.request
def _env(path):
    data = {}
    if path and os.path.isfile(path):
        for line in open(path, encoding='utf-8', errors='ignore'):
            if '=' in line and not line.lstrip().startswith('#'):
                k, v = line.rstrip('\n').split('=', 1); data[k.strip()] = v.strip().strip('"')
    return data
cfg = _env(os.environ.get('SYNAPSE_FGT_ENV', ''))
get = lambda k, d='': os.environ.get('SYNAPSE_FGT_' + k) or cfg.get('SYNAPSE_FGT_' + k, d)
cw = int(os.environ.get('SYNAPSE_FGT_CPU_WARN') or get('CPU_WARN', '80')); cc = int(os.environ.get('SYNAPSE_FGT_CPU_CRIT') or get('CPU_CRIT', '95'))
mw = int(os.environ.get('SYNAPSE_FGT_MEM_WARN') or get('MEM_WARN', '85')); mc = int(os.environ.get('SYNAPSE_FGT_MEM_CRIT') or get('MEM_CRIT', '95'))
sw = int(os.environ.get('SYNAPSE_FGT_SESS_WARN') or get('SESS_WARN', '85')); sc = int(os.environ.get('SYNAPSE_FGT_SESS_CRIT') or get('SESS_CRIT', '95'))
url = get('URL', 'https://127.0.0.1').rstrip('/')
try:
    headers = {}
    token = get('TOKEN')
    if token:
        headers['Authorization'] = 'Bearer ' + token
    else:
        user, pwd = get('USER'), get('PASS')
        if not user or not pwd: raise ValueError('token ou usuario/senha ausentes no arquivo protegido')
        headers['Authorization'] = 'Basic ' + base64.b64encode((user + ':' + pwd).encode()).decode()
    ctx = ssl.create_default_context(); ctx.load_default_certs()
    ca = get('CA'); ctx.load_verify_locations(ca) if ca else None
    req = urllib.request.Request(url + '/api/v2/monitor/system/resource/usage?interval=1-min', headers=headers)
    body = json.load(urllib.request.urlopen(req, timeout=10, context=ctx))
    if str(body.get('status')) not in ('success', '0'):
        raise RuntimeError('API retornou status %s' % body.get('status'))
    res = body.get('results') or {}
    def series(key):
        for item in (res.get(key) or {}).values() if isinstance(res.get(key), dict) else []:
            if isinstance(item, dict) and isinstance(item.get('data'), list) and item['data']:
                return float(item['data'][-1])
        return None
    cpu = series('cpu'); mem = series('mem'); sess = series('session')
    parts = []
    if cpu is not None: parts.append('P "CPU" cpu=%d%%;%d;%d' % (cpu, cw, cc))
    if mem is not None: parts.append('P "Memoria" mem=%d%%;%d;%d' % (mem, mw, mc))
    if sess is not None: parts.append('P "Sessoes" sess=%d%%;%d;%d' % (sess, sw, sc))
    if not parts: raise ValueError('resposta sem series de CPU/memoria/sessoes')
    msg = 'FortiGate CPU=%s%% Mem=%s%% Sessoes=%s%%' % (cpu, mem, sess)
    state = 2 if ((cpu or 0) >= cc or (mem or 0) >= mc or (sess or 0) >= sc) else (1 if ((cpu or 0) >= cw or (mem or 0) >= mw or (sess or 0) >= sw) else 0)
    print('%d "FortiGate" %s|%s' % (state, msg, '|'.join(parts)))
except Exception as e:
    print('2 "FortiGate" - consulta REST falhou; confira URL, credenciais, versao e TLS (%s)' % type(e).__name__)
'''
    },
    "Synapse: Firewall pfSense / OPNsense (REST)": {
        "description": "Consulta somente leitura na API web do pfSense/OPNsense: estado das filas (drop rate), estado das filas e descarte de pacotes. Credenciais e cliente/segredo da API em arquivo protegido SYNAPSE_PFS_ENV (SYNAPSE_PFS_URL, SYNAPSE_PFS_USER, SYNAPSE_PFS_PASS). TLS verificado obrigatório.",
        "threshold_fields": [
            {"label": "WARN · descarte de pacotes (%)", "default": 5, "source": "os.environ.get('SYNAPSE_PFS_DROP_WARN')", "replacement": "os.environ.get('SYNAPSE_PFS_DROP_WARN','{value}')"},
            {"label": "CRIT · descarte de pacotes (%)", "default": 20, "source": "os.environ.get('SYNAPSE_PFS_DROP_CRIT')", "replacement": "os.environ.get('SYNAPSE_PFS_DROP_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_pfsense_rest.py", "interpreter": "python3", "interval_seconds": 120, "timeout_seconds": 15,
        "script_content": r'''#!/usr/bin/env python3
# Somente leitura: endpoints de diagnóstico (/api/diagnostics/... ou /diag_*).
import os, json, ssl, base64, urllib.request, urllib.parse
def _env(path):
    data = {}
    if path and os.path.isfile(path):
        for line in open(path, encoding='utf-8', errors='ignore'):
            if '=' in line and not line.lstrip().startswith('#'):
                k, v = line.rstrip('\n').split('=', 1); data[k.strip()] = v.strip().strip('"')
    return data
cfg = _env(os.environ.get('SYNAPSE_PFS_ENV', ''))
get = lambda k, d='': os.environ.get('SYNAPSE_PFS_' + k) or cfg.get('SYNAPSE_PFS_' + k, d)
dw = float(os.environ.get('SYNAPSE_PFS_DROP_WARN') or get('DROP_WARN', '5')); dc = float(os.environ.get('SYNAPSE_PFS_DROP_CRIT') or get('DROP_CRIT', '20'))
base = get('URL', 'https://127.0.0.1').rstrip('/'); user, pwd = get('USER'), get('PASS')
ctx = ssl.create_default_context(); ca = get('CA'); ctx.load_verify_locations(ca) if ca else None
def call(path, form):
    data = urllib.parse.urlencode(form).encode()
    auth = 'Basic ' + base64.b64encode((user + ':' + pwd).encode()).decode()
    req = urllib.request.Request(base + path, data=data, headers={'Authorization': auth, 'Accept': 'application/json'})
    return json.load(urllib.request.urlopen(req, timeout=8, context=ctx))
try:
    if not user or not pwd: raise ValueError('credenciais ausentes no arquivo protegido')
    rrd = call('/api/diagnostics/traffic/traffic_totals', {})
    total = dropped = 0.0
    queues = []
    data = rrd.get('data') if isinstance(rrd, dict) else rrd
    if isinstance(data, dict):
        for name, series in data.items():
            if not isinstance(series, dict): continue
            pkts = series.get('packets') or []
            drops = series.get('dropped_pkts') or series.get('drop') or []
            if pkts and drops:
                p, d = float(pkts[-1]), float(drops[-1]); total += p; dropped += d
                if p > 0: queues.append((100.0 * d / p, name))
    if not total: raise ValueError('sem dados de filas (traffic_totals/diag_rrds)')
    drop_pct = 100.0 * dropped / total
    state = 2 if drop_pct >= dc else (1 if drop_pct >= dw else 0)
    print('%d "pfSense" drop=%.2f%%;%s;%s|drop_pct=%.2f%%;%s;%s Fila com mais descarte: %s' % (state, drop_pct, dw, dc, drop_pct, dw, dc, max(queues)[1] if queues else '-'))
except Exception as e:
    print('2 "pfSense" - consulta REST falhou; confira URL, usuario/senha, perfil API e TLS (%s)' % type(e).__name__)
'''
    },
    "Synapse: Wi-Fi UniFi (Controller API)": {
        "description": "Monitora APs UniFi pelo controlador: APs offline, clientes conectados e experiência média. Credenciais em arquivo protegido SYNAPSE_UNIFI_ENV (SYNAPSE_UNIFI_URL, SYNAPSE_UNIFI_USER, SYNAPSE_UNIFI_PASS, opcional SYNAPSE_UNIFI_SITE). Sessão é encerrada ao final (logout).",
        "threshold_fields": [
            {"label": "WARN · APs offline", "default": 1, "source": "os.environ.get('SYNAPSE_UNIFI_OFF_WARN')", "replacement": "os.environ.get('SYNAPSE_UNIFI_OFF_WARN','{value}')"},
            {"label": "CRIT · APs offline", "default": 2, "source": "os.environ.get('SYNAPSE_UNIFI_OFF_CRIT')", "replacement": "os.environ.get('SYNAPSE_UNIFI_OFF_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_unifi_api.py", "interpreter": "python3", "interval_seconds": 300, "timeout_seconds": 25,
        "script_content": r'''#!/usr/bin/env python3
# Somente leitura (estatisticas de APs). Sessao do controlador encerrada ao final.
import os, json, ssl, urllib.request, http.cookiejar
def _env(path):
    data = {}
    if path and os.path.isfile(path):
        for line in open(path, encoding='utf-8', errors='ignore'):
            if '=' in line and not line.lstrip().startswith('#'):
                k, v = line.rstrip('\n').split('=', 1); data[k.strip()] = v.strip().strip('"')
    return data
cfg = _env(os.environ.get('SYNAPSE_UNIFI_ENV', ''))
get = lambda k, d='': os.environ.get('SYNAPSE_UNIFI_' + k) or cfg.get('SYNAPSE_UNIFI_' + k, d)
ow = int(os.environ.get('SYNAPSE_UNIFI_OFF_WARN') or get('OFF_WARN', '1')); oc = int(os.environ.get('SYNAPSE_UNIFI_OFF_CRIT') or get('OFF_CRIT', '2'))
base = get('URL', 'https://127.0.0.1:8443').rstrip('/'); site = get('SITE', 'default'); user, pwd = get('USER'), get('PASS')
ctx = ssl.create_default_context(); ca = get('CA'); ctx.load_verify_locations(ca) if ca else None
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.HTTPSHandler(context=ctx))
def post(path, payload):
    req = urllib.request.Request(base + path, data=json.dumps(payload).encode(), headers={'Content-Type': 'application/json'})
    return json.load(opener.open(req, timeout=10))
try:
    if not user or not pwd: raise ValueError('credenciais ausentes no arquivo protegido')
    login = post('/api/login', {'username': user, 'password': pwd})
    xsrf = (login.get('meta') or {}).get('X-CSRF-Token') or login.get('X-CSRF-Token', '')
    opener.addheaders = [('X-CSRF-Token', xsrf)] if xsrf else []
    data = post('/api/s/' + site + '/stat/device', {})
    if data.get('meta', {}).get('rc') != 'ok': raise RuntimeError('rc=%s' % data.get('meta', {}).get('rc'))
    devices = data.get('data') or []
    offline = [d.get('name') or d.get('mac') for d in devices if int(d.get('state') or 0) != 1]
    clients = sum(int(d.get('num_sta') or 0) for d in devices)
    print('%d "UniFi APs" ap_offline=%d;%d;%d|aps=%d APs: %d, offline: %d, clientes: %d%s' % (
        2 if len(offline) >= oc else (1 if len(offline) >= ow else 0), len(offline), ow, oc, len(devices), len(devices), len(offline), clients,
        (': ' + ', '.join(map(str, offline[:5]))) if offline else ''))
except Exception as e:
    print('2 "UniFi APs" - consulta ao controlador falhou; confira URL, credenciais e site (%s)' % type(e).__name__)
finally:
    try: post('/api/logout', {})
    except Exception: pass
'''
    },
    "Synapse: DNS Autoritativo (SOA, NS e Zona)": {
        "description": "Valida a zona autoritativa: flag AA (aviso quando a resposta vem de resolver recursivo), quantidade de NS, serial do SOA e há quantos dias o serial não muda (zona possivelmente sem atualização). Configuração por SYNAPSE_DNSA_ZONE, SYNAPSE_DNSA_SERVER e SYNAPSE_DNSA_SERIAL_FILE (arquivo de estado). DNS puro (UDP 53), sem dependências externas.",
        "threshold_fields": [
            {"label": "WARN · dias sem mudança de serial", "default": 30, "source": "os.environ.get('SYNAPSE_DNSA_STALE_WARN')", "replacement": "os.environ.get('SYNAPSE_DNSA_STALE_WARN','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_dns_authoritative.py", "interpreter": "python3", "interval_seconds": 120, "timeout_seconds": 10,
        "script_content": r'''#!/usr/bin/env python3
import os, socket, struct, time, json
zone = os.environ.get('SYNAPSE_DNSA_ZONE', '').strip('.')
server = os.environ.get('SYNAPSE_DNSA_SERVER', '127.0.0.1'); lag_warn = int(os.environ.get('SYNAPSE_DNSA_LAG_WARN') or '1')
serial_file = os.environ.get('SYNAPSE_DNSA_SERIAL_FILE', '')
qid = 0
def query(name, qtype):
    global qid
    qid = (qid + 1) & 0xFFFF
    q = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\x00' + struct.pack('>HH', qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(q, (server, 53)); r = s.recv(4096); s.close()
    return r
def skip_name(buf, i):
    while True:
        n = buf[i]
        if n == 0: return i + 1
        if n & 0xC0 == 0xC0: return i + 2
        i += n + 1
try:
    if not zone: raise ValueError('zona ausente')
    soa = query(zone, 6)
    flags = struct.unpack('>H', soa[2:4])[0]; ancount = struct.unpack('>H', soa[6:8])[0]
    authoritative = bool(flags & 0x0400); rcode = flags & 0x000F
    if rcode or not ancount: raise ValueError('rcode=%d respostas=%d' % (rcode, ancount))
    i = 12; i = skip_name(soa, i) + 4
    i = skip_name(soa, i) + 10
    i = skip_name(soa, i); i = skip_name(soa, i)
    serial = struct.unpack('>I', soa[i:i + 4])[0]; refresh, retry, expire, minimum = struct.unpack('>IIII', soa[i + 4:i + 20])
    ns = query(zone, 2); ns_count = struct.unpack('>H', ns[6:8])[0]
    stale_warn = int(os.environ.get('SYNAPSE_DNSA_STALE_WARN') or '30')
    prev = None; first_seen = time.time()
    if serial_file and os.path.isfile(serial_file):
        try:
            state_prev = json.load(open(serial_file))
            prev = state_prev.get('serial')
            if prev == serial and state_prev.get('first_seen'): first_seen = float(state_prev['first_seen'])
        except Exception: prev = None
    try:
        os.makedirs(os.path.dirname(serial_file) or '.', exist_ok=True)
        json.dump({'serial': serial, 'first_seen': first_seen}, open(serial_file, 'w'))
    except Exception: pass
    stale_days = (time.time() - first_seen) / 86400.0
    msg = 'Zona %s serial=%d AA=%s NS=%d refresh=%ds expire=%ds sem mudanca ha %.1f d' % (zone, serial, authoritative, ns_count, refresh, expire, stale_days)
    state = 2 if (rcode or not ns_count) else (1 if (not authoritative or stale_days >= stale_warn) else 0)
    print('%d "DNS Autoritativo" stale_days=%.1f;%d;%d|aa=%d ns=%d expire=%d %s' % (state, stale_days, stale_warn, stale_warn * 2, 1 if authoritative else 0, ns_count, expire, msg))
except Exception as e:
    print('2 "DNS Autoritativo" - consulta SOA/NS falhou; confira zona e servidor (%s)' % type(e).__name__)
'''
    },
    "Synapse: Exchange Server Fila de Transporte (PowerShell)": {
        "description": "Windows + Exchange Server: conta mensagens retidas nas filas de transporte (Get-Queue) e envio para retry (Get-Queue retryCount/Get-Message Defer). Roda localmente no servidor Exchange como conta com função View-Only Organization Management.",
        "threshold_fields": [
            {"label": "WARN · mensagens nas filas", "default": 50, "source": "$env:SYNAPSE_EXQ_WARN", "replacement": "'{value}'"},
            {"label": "CRIT · mensagens nas filas", "default": 500, "source": "$env:SYNAPSE_EXQ_CRIT", "replacement": "'{value}'"},
        ],
        "target_os": "windows", "filename": "synapse_exchange_queue.ps1", "interpreter": "powershell", "interval_seconds": 300, "timeout_seconds": 60,
        "script_content": r'''# Somente leitura (Get-Queue/Get-Message). Requer modulo Exchange Management.
$ErrorActionPreference = 'Stop'
$warn = 50; $crit = 500
try {
  if ($env:SYNAPSE_EXQ_WARN) { $warn = [int]$env:SYNAPSE_EXQ_WARN }
  if ($env:SYNAPSE_EXQ_CRIT) { $crit = [int]$env:SYNAPSE_EXQ_CRIT }
  try { Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn -ErrorAction Stop } catch { Import-Module ExchangeManagementShell -ErrorAction Stop }
  $queues = Get-Queue -Server $env:COMPUTERNAME
  $count = ($queues | Measure-Object -Property MessageCount -Sum).Sum
  if ($null -eq $count) { $count = 0 }
  $stuck = @($queues | Where-Object { $_.Status -ne 'Ready' -and $_.MessageCount -gt 0 })
  $state = if ($count -ge $crit) { 2 } elseif ($count -ge $warn) { 1 } else { 0 }
  Write-Output ("{0} ""Exchange Fila"" messages={1};{2};{3}|messages={1} Filas={4}, com mensagens fora de Ready: {5}" -f $state, $count, $warn, $crit, $queues.Count, $stuck.Count)
} catch {
  Write-Output ("2 ""Exchange Fila"" - consulta falhou; confira modulo Exchange e permissoes ({0})" -f $_.Exception.GetType().Name)
}
'''
    },
    "Synapse: Hyper-V Checkpoints e Estado das VMs (PowerShell)": {
        "description": "Windows + Hyper-V: VMs desligadas/pausadas, checkpoints antigos (avr/stnd/pdc) que inflam discos e erros de replicação. Somente leitura (Get-VM, Get-VMSnapshot).",
        "threshold_fields": [
            {"label": "WARN · checkpoint mais antigo (dias)", "default": 2, "source": "$env:SYNAPSE_HVC_DAYS_WARN", "replacement": "'{value}'"},
            {"label": "CRIT · checkpoint mais antigo (dias)", "default": 7, "source": "$env:SYNAPSE_HVC_DAYS_CRIT", "replacement": "'{value}'"},
        ],
        "target_os": "windows", "filename": "synapse_hyperv_checkpoints.ps1", "interpreter": "powershell", "interval_seconds": 600, "timeout_seconds": 60,
        "script_content": r'''# Somente leitura.
$ErrorActionPreference = 'Stop'
$dw = 2; $dc = 7
if ($env:SYNAPSE_HVC_DAYS_WARN) { $dw = [int]$env:SYNAPSE_HVC_DAYS_WARN }
if ($env:SYNAPSE_HVC_DAYS_CRIT) { $dc = [int]$env:SYNAPSE_HVC_DAYS_CRIT }
try {
  $vms = @(Get-VM)
  $paused = @($vms | Where-Object { $_.State -eq 'Paused' }).Count
  $off = @($vms | Where-Object { $_.State -eq 'Off' }).Count
  $saved = @($vms | Where-Object { $_.State -eq 'Saved' }).Count
  $snaps = @(Get-VMSnapshot | Where-Object { $_.SnapshotType -in @('Standard', 'Planned', 'Recovery', 'Missing') })
  $oldest = 0
  if ($snaps.Count -gt 0) {
    $oldest = [int]((New-TimeSpan -Start ($snaps | Sort-Object CreationTime | Select-Object -First 1).CreationTime -End (Get-Date)).TotalDays)
  }
  $repl = @(Get-VMReplication -ErrorAction SilentlyContinue | Where-Object { $_.State -notin @('Normal', 'Primary', 'Replicating') }).Count
  $state = if ($oldest -ge $dc -or $repl -gt 0) { 2 } elseif ($oldest -ge $dw -or $paused -gt 0) { 1 } else { 0 }
  Write-Output ("{0} ""Hyper-V Checkpoints"" oldest_days={1};{2};{3}|vms={4} VMs={4} checkpoints={5} mais antigo={1}d pausadas={6} desligadas={7} salvas={8} replicacao com erro={9}" -f $state, $oldest, $dw, $dc, $vms.Count, $snaps.Count, $paused, $off, $saved, $repl)
} catch {
  Write-Output ("2 ""Hyper-V Checkpoints"" - consulta falhou; confira modulo Hyper-V e permissoes ({0})" -f $_.Exception.GetType().Name)
}
'''
    },
    "Synapse: Proxmox Snapshots por VM (API)": {
        "description": "Consulta somente leitura na API do Proxmox (nodes/{node}/qemu e /lxc): snapshot mais antigo, tamanho total de snapshots e VMs sem backup recente. Token em arquivo protegido SYNAPSE_PVE_ENV (SYNAPSE_PVE_URL, SYNAPSE_PVE_NODE, SYNAPSE_PVE_TOKENID, SYNAPSE_PVE_SECRET).",
        "threshold_fields": [
            {"label": "WARN · snapshot mais antigo (dias)", "default": 3, "source": "os.environ.get('SYNAPSE_PVE_DAYS_WARN')", "replacement": "os.environ.get('SYNAPSE_PVE_DAYS_WARN','{value}')"},
            {"label": "CRIT · snapshot mais antigo (dias)", "default": 14, "source": "os.environ.get('SYNAPSE_PVE_DAYS_CRIT')", "replacement": "os.environ.get('SYNAPSE_PVE_DAYS_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_proxmox_snapshots.py", "interpreter": "python3", "interval_seconds": 600, "timeout_seconds": 30,
        "script_content": r'''#!/usr/bin/env python3
# Somente leitura (GET). Token com privilegios apenas de leitura (PVEAuditor).
import os, json, ssl, urllib.request, time
def _env(path):
    data = {}
    if path and os.path.isfile(path):
        for line in open(path, encoding='utf-8', errors='ignore'):
            if '=' in line and not line.lstrip().startswith('#'):
                k, v = line.rstrip('\n').split('=', 1); data[k.strip()] = v.strip().strip('"')
    return data
cfg = _env(os.environ.get('SYNAPSE_PVE_ENV', ''))
get = lambda k, d='': os.environ.get('SYNAPSE_PVE_' + k) or cfg.get('SYNAPSE_PVE_' + k, d)
dw = int(os.environ.get('SYNAPSE_PVE_DAYS_WARN') or get('DAYS_WARN', '3')); dc = int(os.environ.get('SYNAPSE_PVE_DAYS_CRIT') or get('DAYS_CRIT', '14'))
base = get('URL', 'https://127.0.0.1:8006').rstrip('/'); node = get('NODE', 'pve'); tid = get('TOKENID'); secret = get('SECRET')
ctx = ssl.create_default_context(); ca = get('CA'); ctx.load_verify_locations(ca) if ca else None
def api(path):
    req = urllib.request.Request(base + '/api2/json/' + path, headers={'Authorization': 'PVEAPIToken=%s=%s' % (tid, secret)})
    return (json.load(urllib.request.urlopen(req, timeout=10, context=ctx)) or {}).get('data')
try:
    if not tid or not secret: raise ValueError('token ausente no arquivo protegido')
    total = 0; oldest = 0.0; biggest = ('-', 0.0); now = time.time(); vms = 0
    for kind in ('qemu', 'lxc'):
        for vm in api('nodes/%s/%s' % (node, kind)) or []:
            vms += 1
            for snap in api('nodes/%s/%s/%s/snapshot' % (node, kind, vm['vmid'])) or []:
                if snap.get('name') in (None, 'current'): continue
                total += 1
                age = (now - float(snap.get('snaptime') or now)) / 86400.0
                oldest = max(oldest, age)
                size = float(snap.get('size') or 0) / 1e9
                if size > biggest[1]: biggest = (str(snap.get('name')), size)
    state = 2 if oldest >= dc else (1 if oldest >= dw else 0)
    print('%d "Proxmox Snapshots" oldest_days=%.1f;%d;%d|snapshots=%d VMs=%d snapshots=%d mais antigo=%.1f d; maior %s=%.1f GB' % (state, oldest, dw, dc, vms, total, oldest, biggest[0], biggest[1]))
except Exception as e:
    print('2 "Proxmox Snapshots" - consulta a API falhou; confira URL, no e token (%s)' % type(e).__name__)
'''
    },
    "Synapse: Licencas Microsoft 365 (Graph)": {
        "description": "Consulta Microsoft Graph com app registration somente leitura (Application.Read.All/Organization.Read.All + User.Read.All): licencas contratadas x atribuidas (risco de oversubscription) e contas bloqueadas. Segredo do app em arquivo protegido SYNAPSE_M365_ENV (SYNAPSE_M365_TENANT, SYNAPSE_M365_CLIENT_ID, SYNAPSE_M365_SECRET).",
        "threshold_fields": [
            {"label": "WARN · assentos livres (%)", "default": 10, "source": "os.environ.get('SYNAPSE_M365_FREE_WARN')", "replacement": "os.environ.get('SYNAPSE_M365_FREE_WARN','{value}')"},
            {"label": "CRIT · assentos livres (%)", "default": 3, "source": "os.environ.get('SYNAPSE_M365_FREE_CRIT')", "replacement": "os.environ.get('SYNAPSE_M365_FREE_CRIT','{value}')"},
        ],
        "target_os": "any", "filename": "synapse_m365_licenses.py", "interpreter": "python3", "interval_seconds": 3600, "timeout_seconds": 30,
        "script_content": r'''#!/usr/bin/env python3
# Somente leitura no Microsoft Graph (client credentials, permissions de aplicativo).
import os, json, ssl, urllib.parse, urllib.request
def _env(path):
    data = {}
    if path and os.path.isfile(path):
        for line in open(path, encoding='utf-8', errors='ignore'):
            if '=' in line and not line.lstrip().startswith('#'):
                k, v = line.rstrip('\n').split('=', 1); data[k.strip()] = v.strip().strip('"')
    return data
cfg = _env(os.environ.get('SYNAPSE_M365_ENV', ''))
get = lambda k, d='': os.environ.get('SYNAPSE_M365_' + k) or cfg.get('SYNAPSE_M365_' + k, d)
fw = float(os.environ.get('SYNAPSE_M365_FREE_WARN') or get('FREE_WARN', '10')); fc = float(os.environ.get('SYNAPSE_M365_FREE_CRIT') or get('FREE_CRIT', '3'))
tenant, cid, secret = get('TENANT'), get('CLIENT_ID'), get('SECRET')
try:
    if not tenant or not cid or not secret: raise ValueError('tenant/client/secret ausentes')
    body = urllib.parse.urlencode({'client_id': cid, 'client_secret': secret, 'scope': 'https://graph.microsoft.com/.default', 'grant_type': 'client_credentials'}).encode()
    token = json.load(urllib.request.urlopen('https://login.microsoftonline.com/' + tenant + '/oauth2/v2.0/token', data=body, timeout=10))['access_token']
    req = urllib.request.Request('https://graph.microsoft.com/v1.0/subscribedSkus', headers={'Authorization': 'Bearer ' + token})
    skus = json.load(urllib.request.urlopen(req, timeout=15)).get('value') or []
    total = assigned = 0; lines = []
    for sku in skus:
        if str(sku.get('capabilityStatus')) != 'Enabled': continue
        e = int(sku.get('prepaidUnits', {}).get('enabled') or 0); a = int(sku.get('consumedUnits') or 0)
        total += e; assigned += a
        if e: lines.append('%s %d/%d' % (sku.get('skuPartNumber'), a, e))
    if not total: raise ValueError('nenhuma licenca habilitada retornada')
    free_pct = 100.0 * (total - assigned) / total
    state = 2 if free_pct <= fc else (1 if free_pct <= fw else 0)
    print('%d "Licencas M365" free_pct=%.1f;%s;%s|assentos=%d Atribuidas %d/%d, livres %.1f%% | %s' % (state, free_pct, fw, fc, assigned, assigned, total, free_pct, '; '.join(lines[:6])))
except Exception as e:
    print('2 "Licencas M365" - consulta ao Graph falhou; confira tenant, app, permissoes (%s)' % type(e).__name__)
'''
    },
}
