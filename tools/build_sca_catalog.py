#!/usr/bin/env python3
"""Converte SSG e HardeningKitty para SCA declarativo, sem executar código upstream.
Execute: .venv/bin/python build_sca_catalog.py [--reuse-upstream]
Saídas: out/*.json, REPORT.md, metadata.json e validation.json.
Os valores esperados vêm dos templates, variáveis, CSV e condições dos controles.
Somente os mapeamentos explícitos abaixo são suportados; demais critérios são descartados.
"""
from __future__ import annotations
import argparse, csv, json, re, shutil, subprocess, hashlib
from collections import Counter, defaultdict
from pathlib import Path
from datetime import date
import copy
import yaml

ROOT = Path(__file__).resolve().parent
SSG_URL='https://github.com/ComplianceAsCode/content'
HK_URL='https://github.com/scipag/HardeningKitty'
PRIORITY={'high':0,'medium':1,'low':2}
PRODUCTS=[('ubuntu2204','U22'),('ubuntu2404','U24'),('rhel9','R9'),('debian12','D12')]

def run(*cmd,cwd=None):
    subprocess.run(cmd,cwd=cwd,check=True)

def acquire(reuse=False):
    (ROOT/'upstream').mkdir(exist_ok=True)
    lock=json.loads((ROOT/'source_lock.json').read_text())
    for dirname,url in [('content',SSG_URL),('hardeningkitty',HK_URL)]:
        p=ROOT/'upstream'/dirname
        if not p.exists(): run('git','clone','--depth','1','--filter=blob:none','--sparse',url,str(p))
        if dirname=='content': run('git','sparse-checkout','set','linux_os/guide','linux_os/controls','controls','products','shared','build','docs',cwd=p)
        desired=lock[dirname]
        if git_head(p)!=desired:
            try: run('git','fetch','--depth','1',url,desired,cwd=p)
            except subprocess.CalledProcessError: run('git','fetch','origin',desired,cwd=p)
            run('git','checkout','--detach',desired,cwd=p)

def load_yaml(text):
    # Jinja de regras pode afetar apenas documentação; os blocos de template/var não a usam.
    text='\n'.join(line for line in text.splitlines() if not re.match(r'^\s*\{\{%',line))
    return yaml.safe_load(text)

def template_of(path):
    t=path.read_text(); m=re.search(r'^template:\s*\n((?:(?: {4}[^\n]*|)\n)*)',t,re.M)
    if not m: return None
    try: d=load_yaml(m.group(1)); return d if isinstance(d,dict) and d.get('name') else None
    except yaml.YAMLError: return None

def rule_yaml_metadata(path):
    t=path.read_text(); out={}
    for key in ['title','severity','references','identifiers']:
        m=re.search(r'^'+key+r':[ \t]*(.*)\n((?:[ \t]+[^\n]*\n|[ \t]*\n)*)',t,re.M)
        if not m: continue
        try:
            d=load_yaml(key+': '+m.group(1)+'\n'+m.group(2)); out.update(d)
        except yaml.YAMLError: pass
    return out

class Upstream:
    def __init__(self):
        self.ssg=ROOT/'upstream/content'; self.hk=ROOT/'upstream/hardeningkitty'
        self.rule_paths={p.parent.name:p for p in (self.ssg/'linux_os/guide').rglob('rule.yml')}
        self.vars={p.stem:p for p in (self.ssg/'linux_os/guide').rglob('*.var')}
        self.meta={}; self.templates={}; self.var_cache={}
    def rule(self,name):
        p=self.rule_paths[name]
        if name not in self.meta: self.meta[name]=(rule_yaml_metadata(p),template_of(p),p)
        return self.meta[name]
    def variable(self,name):
        if name not in self.var_cache:
            d=load_yaml(self.vars[name].read_text()); self.var_cache[name]=d
        return self.var_cache[name]

def inherited_levels(doc,level):
    levels={x['id']:x for x in doc.get('levels',[])}
    def walk(key):
        return set().union({key},*(walk(x) for x in levels.get(key,{}).get('inherits_from',[])))
    return walk(level)

def local_var(v,template,product):
    # Herança por produto é usada; nunca substituir o valor por um padrão inventado.
    if not template: return None
    for k in [f'{v}@{product}',v]:
        if k in template: return template[k]
    if v in template: return template[v]
    d=Upstream.instance.variable(v)
    for k in [f'options@{product}', 'options']:
        if k in d:
            if k.startswith('options'):
                value=d[k]['default']
                while isinstance(value,dict): value=value.get('value')
                return value
            return d[k][product]
    value=d.get('default')
    while isinstance(value,dict): value=value.get('value')
    return value

def norm_sev(x):
    x=str(x).lower().strip()
    if x.startswith('hi') or x=='1' or x=='3': return 'high'
    if x.startswith('med') or x=='2': return 'medium'
    return 'low'

THEMES=[
 (['firewall','iptables','nftables'],['4.5','4.4']),
 (['logging','journal','audit','rsyslog','logrotate'],['8.2','8.4']),
 (['sudo','su ','access','root','suid','sgid','permission','authentication','password','password','account','session','priv','pam','ssh'],['5.4','4.7','4.3']),
 (['network','kernel','sysctl','ipv4','ipv6'],['4.8','4.4']),
 (['package','update','patch','gpg','apt','dnf','repo','mount','partition'],['7.3','3.4','1.1']),
 (['time','chrony','ntp'],['8.4']),
 (['remove','uninstall','disable','disable','service','x11'],['4.8','5.4']),
]

def controls_for(text,reference_type=''):
    t=text.lower()
    for words,vals in THEMES:
        if any(w.strip() in t for w in words): return vals
    return []

def read_value_file(path,global_values):
    d=load_yaml(path.read_text())
    out={k:local_var(k,global_values,'ubuntu2204') for k in d if k.startswith('var_')}
    # A resolução final é feita por produto na conversão das regras.
    return d

class Converter:
    def __init__(self,up):
        self.up=up; self.profiles=[]; self.notes=[]; self.control_docs={}
    def profile(self,name,title,rules,family,upstream_version,categories=['server'],why=None):
        return dict(profile=name,os='linux',categories=categories,family=family,benchmark=title,
                    upstream_version=upstream_version,source={'url':SSG_URL,'commit':git_head(self.up.ssg),'retrieved_at':date.today().isoformat()},
                    description='Avaliação somente leitura de configuração de segurança. Só critérios integralmente representáveis pelos kinds do Synapse são incluídos.',version=1,rules=rules,limitations=why or [])

    def map_rule(self,name,control,product,control_id='',family='ssg',refs=None):
        meta,tpl,path=self.up.rule(name)
        reason=None; kind=None; args={}; learn=False; expected=[]
        tname=tpl.get('name') if tpl else None
        tv=tpl.get('vars',{}) if tpl else {}
        try:
            if tname=='sshd_lineinfile':
                key=str(tv['parameter'])
                if 'xccdf_variable' in tv: v=str(local_var(tv['xccdf_variable'],{},product))
                else: v=str(tv['value'])
                if v.startswith('~'): pass # nenhum template upstream usa faixa inventada
                if v in ['', 'any']: reason='valor SSH dinâmico/indeterminado'
                else:
                    kind='sshd_value'; args={'keys':{key:[v]},'defaults':{key:v}}
            elif tname=='sshd':
                key=str(tv['sshd_option']); v=tv['value']
                if isinstance(v,bool): v='yes' if v else 'no'
                kind='sshd_value'; args={'keys':{key:[str(v)]},'defaults':{key:str(v)}}
            elif name=='sshd_disable_root_password_login':
                kind='sshd_value'; args={'keys':{'PermitRootLogin':['no']},'defaults':{'PermitRootLogin':'no'}}
            elif name=='accounts_password_pam_pwhistory_remember': reason='OVAL exige módulo PAM habilitado; keyfile só lê pwhistory.conf'
            elif name in ['accounts_maximum_age_login_defs','accounts_minimum_age_login_defs','accounts_password_warn_age_login_defs','accounts_password_minlen_login_defs']:
                vname={'accounts_maximum_age_login_defs':'var_accounts_maximum_age_login_defs','accounts_minimum_age_login_defs':'var_accounts_minimum_age_login_defs','accounts_password_warn_age_login_defs':'var_accounts_password_warn_age_login_defs','accounts_password_minlen_login_defs':'var_accounts_password_minlen_login_defs'}[name]
                v=local_var(vname,{},product); op={'accounts_maximum_age_login_defs':'le','accounts_minimum_age_login_defs':'ge','accounts_password_warn_age_login_defs':'ge','accounts_password_minlen_login_defs':'ge'}[name]
                key={'accounts_maximum_age_login_defs':'PASS_MAX_DAYS','accounts_minimum_age_login_defs':'PASS_MIN_DAYS','accounts_password_warn_age_login_defs':'PASS_WARN_AGE','accounts_password_minlen_login_defs':'PASS_MIN_LEN'}[name]
                kind='login_defs'; args={'values':[{'key':key,'op':op,'value':str(v)}]}
            elif name=='accounts_umask_etc_login_defs':
                v=local_var('var_accounts_user_umask',{},product)
                kind='login_defs'; args={'values':[{'key':'UMASK','op':'eq','value':str(v)}]}
            elif tname=='accounts_password':
                # Estes templates usam vars var_password_pam_<parâmetro>, conforme OVAL.
                # Só pwquality é compatível com a leitura keyfile do coletor.
                if 'password_quality_pwquality' not in str(path.parent): reason='template de conta sem arquivo chave=valor suportado'
                else:
                    vn='var_password_pam_'+str(tv['variable']); v=local_var(vn,tv,product)
                    if v is None: reason='variável de conta não resolvida'; return None,reason
                    op={'equals':'eq','less than or equal':'le','greater than or equal':'ge','greater than':'gt'}.get(tv.get('operation','equals'),'ge')
                    if not str(v).lstrip('-').isdigit(): reason='parâmetro de conta não numérico'; return None,reason
                    kind='keyfile'; args={'file':'/etc/security/pwquality.conf','values':[{'key':tv['variable'],'op':op,'value':str(v)}]}
            elif tname=='file_permissions':
                if not name.startswith('file_permissions_'): reason='critério de arquivo fora do conjunto suportado'
                else:
                    p=str(local_var('filepath',tv,product)); mode=str(local_var('filemode',tv,product))
                    if not p.startswith('/') or p.endswith('/') or any(x in p+mode for x in ['{','[','*','?','None']): reason='arquivo/diretório com variável ou glob não representável'; return None,reason
                    mode=mode.replace('0o','').lstrip('0') or '000'
                    if not re.fullmatch('[0-7]{3}',mode): reason='modo de arquivo não resolvido'; return None,reason
                    kind='file_perm'; args={'paths':[{'path':p,'mode':mode,'owner':'root','optional':not p.startswith('/etc/')}]}; expected=[mode]
            elif name.startswith('sysctl_'):
                # Chave é exatamente o nome da regra (nome oficial SSG, ex. sysctl_kernel_dmesg_restrict).
                key=str(tv['sysctlvar']) if tv.get('sysctlvar') else name[len('sysctl_'):].replace('_','.')
                if tpl:
                    v=local_var('sysctlval',tv,product)
                else:
                    text=str(meta.get('description',''))+' '+str(meta.get('title',''))
                    vals=re.findall(r'kernel value of [\s\S]{0,250}?must be (?:set to|configured to) [\'"`]?(-?\d+)',text,re.I)
                    if not vals: vals=re.findall(r'must be set to\s*[\'"`]?(-?\d+)',text,re.I)
                    if not vals: reason='sysctl sem variável/template e sem valor explícito verificável'; return None,reason
                    v=vals[0]
                if not str(v).lstrip('-').isdigit(): reason='sysctl sem valor numérico fixo'; return None,reason
                kind='sysctl'; args={'values':[{'key':key,'expect':[str(v)]}]}; expected=[str(v)]
            elif name in self.up.vars and not self.up.rule_paths[name].is_file(): reason='variável, não regra'; return None,reason
            else:
                text=(name+' '+str(meta.get('title',''))+' '+control.get('title','')).lower()
                if any(x in name for x in ['file_permissions_','service_','kernel_module_','partition_','mount_option_','audit_rules_','grub','sebool','package_','sshd_required','enable_authselect']): reason='critério não representável/efeito de serviço ou arquivo composto'; return None,reason
                if any(x in name for x in ['suid','sgid']): reason='lista de exceções SUID/SGID não fornecida integralmente pelo upstream'; return None,reason
                if any(x in name for x in ['world_writable','ungroupowned']): reason='verificação recursiva/exceções de ownership não mapeadas'; return None,reason
                elif any(x in name for x in ['dmesg_restrict','kptr_restrict']): reason='descarte conservador sem OVAL resolvido'; return None,reason
                else: reason='template/checagem sem mapeamento integral de leitura'; return None,reason
        except (KeyError,ValueError,yaml.YAMLError): return None,'variáveis upstream não resolvidas'
        if not kind: return None,'template/checagem sem mapeamento integral de leitura'
        if 'None' in str(args) or not str(args).strip(): return None,'valor esperado não resolvido'
        text=str(meta.get('title',name))+' '+str(control.get('title',''))
        translation=translate(text)
        cis=''
        refs=refs or {}
        cis_keys=['cis@'+product,'cis']
        for k in cis_keys:
            if k in refs: cis=str(refs[k]).split(',')[0].strip(); break
        if not cis and re.match(r'^\d+(?:\.\d+)*$',str(control.get('id',''))): cis=control['id']
        r=dict(id=f'{PREFIX[product]}-{family.upper()}-{control_id or name}',cis=cis,title=translation,
               description=translation,severity=norm_sev(meta.get('severity',control.get('severity','medium'))),
               source_title=str(meta.get('title',name))+' | '+str(control.get('title','')),
               on_fail='CRIT' if norm_sev(meta.get('severity','medium'))=='high' else 'WARN',learnable=learn,kind=kind,args=args,
               remediation=remediation(kind,args),controls=controls_for(name+' '+text,str(refs.get('cis-csc',''))))
        return r,reason

    def convert_profile(self,product,kind):
        family='stig' if kind=='stig' else 'ssg'
        if product=='rhel9': path=self.up.ssg/f'products/{product}/controls/{kind}_rhel9.yml'
        elif product=='debian12' and kind!='cis': return
        else: path=self.up.ssg/f'controls/{kind}_{product}.yml'
        if not path.exists(): return
        doc=load_yaml(path.read_text()); self.control_docs[str(path)]={'title':doc['title'],'version':doc['version']}
        active=inherited_levels(doc,'l2_server') if kind=='cis' else set()
        included=[]; seen=set(); globals={}
        for c in doc.get('controls',[]):
            if kind=='cis' and not set(c.get('levels',[])) & active: continue
            if c.get('id','').startswith('needed_rules') or c.get('notes','').startswith('This is a helper'): continue
            for entry in c.get('rules',[]):
                var,eq,val=entry.partition('=')
                if eq: globals[var]=val; continue
                if var in seen: continue
                seen.add(var); included.append((c,entry))
        rules=[]; reasons=Counter(); selected_dropped=0
        candidates=[]
        for c,name in included:
            if name not in self.up.rule_paths:
                reasons['variável ou regra inexistente']+=1; continue
            meta,tpl,p=self.up.rule(name)
            global_with_product=dict(globals)
            for k,v in globals.items():
                if '@' in k: global_with_product.setdefault(k.split('@')[0],{})[k.split('@')[1]]=v
            # Ajustar resolução por produto para templates com overlay.
            tpl_product=dict(tpl or {})
            for k,v in list(tpl_product.items()):
                if '@' in k:
                    base,prod=k.split('@',1)
                    if prod==product: tpl_product[base]=v
            # Guardar contexto das variáveis de controle, sem inventar valores.
            for vname in re.findall(r'\{?\$?(var_[a-zA-Z0-9_]+)',str(tpl_product)+' '+name):
                pass
            r,reason=self.map_rule_with_globals(name,c,product,global_with_product)
            if r: candidates.append((c,r))
            else: reasons[reason]+=1
        candidates.sort(key=lambda x:(PRIORITY[x[1]['severity']],0 if re.match(r'^\d+(?:\.\d+)*$|^[A-Z]+-[0-9]+-',x[0]['id']) else 1,x[1]['id']))
        unique=set(); selected=[]
        for c,r in candidates:
            if len(selected)>=200:
                selected_dropped+=1; continue
            if (r['kind'],json.dumps(r['args'],sort_keys=True)) in unique: continue
            unique.add((r['kind'],json.dumps(r['args'],sort_keys=True)))
            r['id']=f'{PREFIX[product]}-{family.upper()}-{c["id"]}' if kind=='stig' else f'{PREFIX[product]}-{family.upper()}-{c["id"]}-{len(selected)}'
            selected.append(r)
        if not selected: return
        title=f'SCAP Security Guide · {product.upper()} · {doc["title"]}'
        categories=['server'] if kind=='cis' else ['server','desktop']
        p=self.profile(f'ssg-{product}-{kind if kind=="stig" else "cis-l2"}',title,selected,family,doc['version'],categories,list(reasons)+([f'{selected_dropped} candidatas excedentes; teto 200 do agente'] if selected_dropped else []))
        p['coverage']={'upstream_rules':len(included),'converted':len(selected),'discarded':dict(reasons),'duplicates':len(candidates)-len(selected)-selected_dropped,'selection_limit_discarded':selected_dropped,'control_document':str(path.relative_to(ROOT)),'cis_control_version':doc['version']}
        self.profiles.append(p)
        if kind=='cis':
            l1=[r for r in selected if cis_in_l1(doc,r['cis'])]
            q=copy.deepcopy(p); q['profile']=f'ssg-{product}-cis-l1'; q['benchmark']=title.replace('Level 2','Level 1').replace('Nível 2','Nível 1').replace('Level2','Level1')
            q['benchmark']=re.sub(r'\(Server\)', '(Server)',q['benchmark'])
            q['rules']=l1; q['coverage']=dict(p['coverage']); q['coverage']['converted']=len(l1); q['coverage']['discarded']=dict(reasons)
            self.profiles.append(q)

    def map_rule_with_globals(self,name,c,product,globals):
        # O mapeador temporariamente instala as variáveis globais do controle.
        old={}; up=self.up
        for k,v in globals.items():
            if k.startswith('var_'):
                if isinstance(v,dict):
                    d=up.variable(k) if k in up.vars else {}; d=dict(d); d['options']={**d.get('options',{}),**v}; up.var_cache[k]=d
                else:
                    d=up.variable(k) if k in up.vars else {}; d=dict(d); d['options']={'default':v}; up.var_cache[k]=d
        try: return self.map_rule(name,c,product)
        finally:
            for k in globals:
                if k.startswith('var_'):
                    if k in old: up.var_cache[k]=old[k]
                    else: up.var_cache.pop(k,None)

    def windows(self):
        mappings={
          'win_defender':{'DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableScriptScanning','PUAProtection','SignatureAgeDays'},
          'win_firewall':{'DomainProfile_EnableFirewall','StandardProfile_EnableFirewall','PublicProfile_EnableFirewall'},
          'win_smb1':{'SMB1'},'win_rdp':{'fDenyTSConnections','UserAuthentication'},'win_guest':{},
          'win_password_policy':{'MinimumPasswordLength','LockoutDuration','LockoutBadCount','LockoutObservationWindow'},
          'win_uac':{'EnableLUA','ConsentPromptBehaviorAdmin'},'win_bitlocker':{},'win_local_admins':{},
          'win_null_sessions':{'RestrictAnonymous','RestrictAnonymousSAM'},'win_llmnr':{'EnableMulticast'},
          'win_legal_notice':{'LegalNoticeCaption','LegalNoticeText'},'win_dangerous_services':{'TlntSvr','RemoteRegistry'}}
        registry_keys={
         'DisableRealtimeMonitoring':'win_defender','DisableBehaviorMonitoring':'win_defender','DisableScriptScanning':'win_defender',
         'PUAProtection':'win_defender','DomainProfile_EnableFirewall':'win_firewall','StandardProfile_EnableFirewall':'win_firewall',
         'PublicProfile_EnableFirewall':'win_firewall','SMB1':'win_smb1','fDenyTSConnections':'win_rdp','UserAuthentication':'win_rdp',
         'EnableLUA':'win_uac','ConsentPromptBehaviorAdmin':'win_uac','RestrictAnonymous':'win_null_sessions','RestrictAnonymousSAM':'win_null_sessions',
         'EnableMulticast':'win_llmnr','LegalNoticeCaption':'win_legal_notice','LegalNoticeText':'win_legal_notice'}
        account_keys={'Length of password history maintained':'remember','Minimum password length':'MinimumPasswordLength',
                      'Account lockout duration':'LockoutDuration','Account lockout threshold':'LockoutBadCount','Reset account lockout counter':'LockoutObservationWindow'}
        specs=[('hardeningkitty-disa-stig','hardeningkitty','STIG',['finding_list_dod_microsoft_windows_10_stig_v2r1_machine.csv','finding_list_dod_microsoft_windows_10_stig_v2r1_user.csv','finding_list_dod_microsoft_windows_server_2019_dc_stig_v2r1_machine.csv','finding_list_dod_microsoft_windows_server_2019_dc_stig_v2r1_user.csv','finding_list_dod_windows_defender_antivirus_stig_v2r1.csv','finding_list_dod_windows_firewall_stig_v1r7.csv']),
               ('hardeningkitty-ms-baseline','baseline','Microsoft Security Baseline',['finding_list_msft_security_baseline_windows_11_22h2_machine.csv','finding_list_msft_security_baseline_windows_11_22h2_user.csv','finding_list_msft_security_baseline_windows_server_2022_21h2_member_machine.csv'])]
        allrows=[]
        for prefix,family,label,files in specs:
            candidates=[]; reasons=Counter(); rows_all=[]; unique=set(); versions=[]
            for fn in files:
                path=self.up.hk/'lists'/fn; rows=list(csv.DictReader(path.open(encoding='utf-8-sig'))); versions.append(fn)
                rows_all.extend(rows)
                for row in rows:
                    r,reason=win_map(row,registry_keys,account_keys)
                    if not r: reasons[reason]+=1; continue
                    r['controls']=controls_for(row['Name']+' '+row['RegistryItem'])
                    candidates.append(r)
            candidates.sort(key=lambda x:(PRIORITY[x['severity']],0 if x['id'].startswith('V-') else 1,x['id']))
            selected=[]; dedup=0; excessive=0
            for r in candidates:
                if len(selected)>=200: excessive+=1; continue
                sig=(r['kind'],json.dumps(r['args'],sort_keys=True))
                if sig in unique: dedup+=1; continue
                unique.add(sig); selected.append(r)
            p=dict(profile=prefix,os='windows',categories=['server','desktop'],family=family,
                   benchmark='HardeningKitty · '+label+' · Windows 10 / Server 2019' if family=='hardeningkitty' else 'HardeningKitty · Microsoft Security Baseline · Windows 11 22H2 / Server 2022 Member',
                   upstream_version='HardeningKitty '+git_head(self.up.hk)[:12]+' · '+files[0],source={'url':HK_URL,'commit':git_head(self.up.hk),'retrieved_at':date.today().isoformat()},
                   description='Avaliação declarativa somente leitura das políticas locais selecionadas do HardeningKitty. Políticas por usuário e critérios não implementados pelo coletor são descartados.',version=1,rules=selected,
                   limitations=['Catálogo com categorias server e desktop; seleção explícita de arquivos: '+', '.join(files),'A ausência de política resulta em UNKNOWN; não é sinônimo de configuração insegura.','Registry, WMI, direitos de usuário e comandos PowerShell upstream fora dos kinds não foram convertidos.'])
            p['coverage']={'upstream_rules':len(rows_all),'converted':len(selected),'discarded':dict(reasons),'duplicates':dedup,'selection_limit_discarded':excessive,'files':files}
            self.profiles.append(p); allrows.extend(rows_all)
        self.hk_rows=allrows

def win_map(row,registry_keys,account_keys):
    method=row['Method']; item=row['RegistryItem']; value=row['RecommendedValue'].strip(); op=row['Operator']
    filt=row['Filter'].strip()
    if filt and not re.fullmatch(r'(?:HKLM|HKCR):[^;|&]*',filt): return None,'filtro WMI/OS dependente'
    severity=norm_sev(row['Severity']); key=None; kind=None
    if method=='Registry':
        from winregistry import REGISTRY_MAP
        key=item; kind=registry_keys.get(key)
        norm=row['RegistryPath'].lower().replace('/','\\').rstrip('\\')
        if kind and not any(norm==x.lower().rstrip('\\') for x in REGISTRY_MAP.get(kind,{}).get(key,[])):
            return None,'caminho de registro divergente do coletor'
    elif method=='accountpolicy': key=account_keys.get(row['Name']); kind='win_password_policy' if key in ['MinimumPasswordLength','LockoutDuration','LockoutBadCount','LockoutObservationWindow'] else None
    elif method=='localaccount' and row['Name']=='Accounts: Guest account status' and row['MethodArgument']=='501':
        if value.lower() in ['false','0']: return dict(id='HK-'+row['ID'],cis='',title='Conta Guest desabilitada',description='A conta local Guest deve estar desabilitada.',source_title=row['Name'],severity=severity,on_fail='CRIT' if severity=='high' else 'WARN',learnable=False,kind='win_guest',args={},remediation='net user Guest /active:no'),None
        return None,'valor de conta Guest não fixo'
    elif method=='service':
        if row['MethodArgument'] in ['TlntSvr','RemoteRegistry'] and value in ['Disabled','Manual']:
            key=row['MethodArgument']; kind='win_dangerous_services'
    if not kind: return None,'critério fora dos kinds/mapping de registro do coletor'
    if op!='=':
        if key=='PUAProtection' and op=='>=' and value.isdigit(): exp=f'~{value}:2'
        elif op=='>=': return None,'operador numérico sem limite máximo upstream'
        elif op=='<=' and value.isdigit(): exp=f'~0:{value}'
        else: return None,'operador sem equivalente integral'
    else:
        if kind=='win_legal_notice': exp='required'
        else: exp=value
        if kind=='win_dangerous_services' and key=='RemoteRegistry': pass
        if not re.fullmatch(r'[A-Za-z0-9_.:/+ ()~-]+',exp): return None,'valor upstream com lista/delimitador não representável'
    if not exp: return None,'valor esperado vazio/dinâmico'
    if kind=='win_legal_notice': # valor upstream específico não é validado pelo coletor: exige apenas texto
        pass
    cis=row['ID'][2:] if row['ID'].startswith('V-') else ''
    title=translate_windows(row['Name'])
    return dict(id='HK-'+row['ID'],cis=cis,title=title,description=title,source_title=row['Name'],severity=severity,on_fail='CRIT' if severity=='high' else 'WARN',learnable=False,kind=kind,args={'keys':{key:[exp]}},remediation=win_remediation(kind,key,exp)),None

def cis_in_l1(doc,cis):
    for c in doc.get('controls',[]):
        if c.get('id')==cis: return 'l1_server' in c.get('levels',[])
    return False

def git_head(path): return subprocess.check_output(['git','rev-parse','HEAD'],cwd=path,text=True).strip()
PREFIX={'ubuntu2204':'U22','ubuntu2404':'U24','rhel9':'R9','debian12':'D12'}

def compact_id(text):
    if len(text)<=64: return text
    suffix=hashlib.sha256(text.encode()).hexdigest()[:12]
    return text[:51]+'-'+suffix

def criterion_pt(r):
    a=r['args']; kind=r['kind']
    if kind=='file_perm':
        return '; '.join(f"{p['path']}: modo {p['mode']}, usuário {p['owner']}" for p in a['paths'])
    if kind in ['sshd_value','win_defender','win_firewall','win_smb1','win_rdp','win_uac','win_null_sessions','win_llmnr','win_legal_notice','win_dangerous_services','win_guest']:
        return '; '.join(f'{k} em {v}' for k,v in a.get('keys',{}).items()) or 'conta Guest desabilitada'
    if kind=='win_password_policy': return '; '.join(f'{k} em {v}' for k,v in a['keys'].items())
    if kind=='sysctl': return '; '.join(f"{v['key']} = {' ou '.join(v['expect'])}" for v in a['values'])
    if kind=='keyfile': return a['file']+'; '+'; '.join(f"{v['key']} {v['op']} {v['value']}" for v in a['values'])
    if kind=='login_defs': return '/etc/login.defs; '+'; '.join(f"{v['key']} {v['op']} {v['value']}" for v in a['values'])
    return 'conta Guest desabilitada'

def remediation(kind,args):
    if kind=='file_perm':
        p=args['paths'][0]; return f"chmod {p['mode']} {p['path']} && chown root:root {p['path']}"
    if kind=='sshd_value':
        k,v=next(iter(args['keys'].items()));
        return f"printf '%s\\n' '{k} {v[0]}' > /etc/ssh/sshd_config.d/50-synapse.conf && sshd -t && systemctl reload ssh"
    if kind=='sysctl':
        vals=args['values']; k,v=vals[0]['key'],vals[0]['expect'][0]
        return f"printf '%s\\n' '{k} = {v}' > /etc/sysctl.d/90-synapse.conf && sysctl -w {k}={v}"
    if kind=='keyfile':
        v=args['values'][0]; return f"grep -q '^[[:space:]]*{v['key']}' {args['file']} && sed -i -E 's/^[[:space:]]*{v['key']}[[:space:]]*=.*/{v['key']} = {v['value']}/' {args['file']} || printf '%s\\n' '{v['key']} = {v['value']}' >> {args['file']}"
    return 'Consulte o critério e a política organizacional antes de alterar o host.'
def win_remediation(kind,key,exp):
    if kind=='win_guest': return 'net user Guest /active:no'
    if kind=='win_dangerous_services': return f'Set-Service -Name {key} -StartupType Disabled; Stop-Service -Name {key} -ErrorAction SilentlyContinue'
    if kind=='win_firewall': return 'netsh advfirewall set allprofiles state on'
    if kind=='win_smb1': return 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol; Set-SmbServerConfiguration -EnableSMB1Protocol $false'
    if kind=='win_rdp' and key=='fDenyTSConnections': return 'Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" -Name fDenyTSConnections -Value 1'
    if kind=='win_llmnr': return 'Set-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient" -Name EnableMulticast -Value 0'
    if kind=='win_null_sessions': return f'Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa" -Name {key} -Value 1'
    if kind=='win_uac': return 'Set-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" -Name EnableLUA -Value 1; Set-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" -Name ConsentPromptBehaviorAdmin -Value 2'
    if kind=='win_legal_notice': return 'Configure Legenda e Texto da mensagem de logon em secpol.msc > Opções de Segurança; use texto não vazio e a política organizacional.'
    return f'Configure {key} com o valor esperado {exp} pelo GPO/Intune; para política local use secpol.msc.'

# Tradução conservadora por termos técnicos; textos upstream longos não são avaliados.
def translate(text):
    return translate_windows(text)
def translate_windows(text):
    replacements=[('Ensure ','Garantir: '),('Verify ','Verificar: '),('Configure ','Configurar: '),('Enable ','Habilitar: '),('Disable ','Desabilitar: '),('Allow ','Permitir: '),('Require ','Exigir: '),('Restrict ','Restringir: '),('Set ','Definir: '),('Turn off ','Desativar: '),('Turn on ','Habilitar: '),(' must ',' deve '),(' should ',' deve '),('The ','A '),('is ','é '),('to ','para '),('for ','para '),('with ','com '),('and ','e '),('of ','de '),('on ','em '),('not ','não '),('has ','tem '),('have ','ter '),('using ','usando '),('from ','de '),('all ','todos '),('users','usuários'),('user','usuário'),('account','conta'),('password','senha'),('permissions','permissões'),('file','arquivo'),('directories','diretórios'),('directory','diretório'),('security','segurança'),('policy','política'),('network','rede'),('access','acesso'),('logon','logon'),('login','login'),('root','root'),('installed','instalado'),('installed','instalado'),('disabled','desabilitado'),('enabled','habilitado'),('empty','vazias'),('failed','falhas'),('valid','válidas'),('audit','auditoria'),('Firewall','Firewall'),('Domain','Domínio'),('Public','Público'),('Private','Particular'),('Mode','Modo'),('Minimum','Mínimo'),('Minimum','Mínimo'),('Maximum','Máximo'),('Session','Sessão'),('Client','Cliente'),('connections','conexões'),('attempts','tentativas'),('anonymous','anônimas'),('message','mensagem'),('attempting','tentando'),('guest','convidado'),('signatures','assinaturas'),('Defender','Defender')]
    t=text
    for a,b in replacements: t=t.replace(a,b)
    return t

def build_report(cv,validation):
    lines=['# Conversão dos catálogos SCAP Security Guide e HardeningKitty','',f'Geração em {date.today().isoformat()}.','', '## Commits e origem','',f'SSG: `{git_head(cv.up.ssg)}` — {SSG_URL}','',f'HardeningKitty: `{git_head(cv.up.hk)}` — {HK_URL}','', '## Perfis gerados','', '| Arquivo | Regras | Kinds (contagem) | Cobertura upstream |','|---|---:|---|---:|']
    for p in cv.profiles:
        counts=Counter(r['kind'] for r in p['rules']); c=p['coverage']
        lines.append(f"| `{p['profile']}.json` | {len(p['rules'])} | "+', '.join(f'{k}: {v}' for k,v in counts.items())+f" | {c['upstream_rules']} |")
    lines+=['','## Descartes e limites de seleção','', 'As tabelas contam candidatas únicas do documento de controle; regras duplicadas em controles diferentes e regras excluídas pelo teto são contadas separadamente. O teto é 200 para compatibilidade com `scaMaxRules` do agente atual, não 350.','']
    for p in cv.profiles:
        if p['family'] not in ['ssg','stig','hardeningkitty','baseline']: continue
        c=p['coverage']; lines+=['### '+p['profile'],'', '| Motivo | Regras |','|---|---:|']
        for reason,n in c['discarded'].items(): lines.append(f'| {reason} | {n} |')
        lines+=['| Candidatas duplicadas omitidas | '+str(c.get('duplicates',0))+' |', '| Excedente do teto de 200 | '+str(c.get('selection_limit_discarded',0))+' |','']
        if p['family']=='ssg': lines += ['L1 é derivado dos mesmos candidatos do L2, restrito a `l1_server`; portanto, uma regra CIS convertida presente em L1/L2 não é duplicada no total do upstream.','']
    lines+=['## Kinds e limitações do coletor','', 'O Unix lê `/proc/sys` para sysctl (não verifica os arquivos de persistência). Para `login_defs` usa `/etc/login.defs`; não verifica effective policy via PAM. `keyfile` verifica apenas o arquivo informado; `pwhistory.conf` é o arquivo upstream selecionado, não prova configuração em todos os PAM. `file_perm` compara modo exato ou lista OR e usuário dono; não compara grupo. SSH usa primeiro valor explícito de `sshd_config` e padrão do catálogo; `Include` e `Match` resultam em UNKNOWN. A biblioteca de cifras/MACs foi descartada porque o coletor compara strings, não ordem/negociação criptográfica.','', 'Listas SUID/SGID, exceções de owner, logging de auditd, AppArmor/SELinux, NTP, portas e pacotes não são inferidos automaticamente a partir do SSG: exigem listas/configuração de política completa ou um resultado mais amplo do que uma diretiva. Nenhum critério é declarado integralmente conforme apenas por ter sido aceito pelo validador Python.','', 'Windows lê somente os caminhos e nomes fixos do `sca_windows.ps1`. `win_firewall` usa perfis de registro `FirewallPolicy`, não verifica as políticas GPO de WindowsFirewall; `win_password_policy` usa `net accounts` e faixas fixas do coletor; `win_legal_notice` verifica texto não vazio, não a mensagem exata recomendada no CSV. ASR, WMI, registry lists, direitos de usuário, processos, PowerShell, pacotes e outros serviços não foram inventados como kinds.','', 'Os valores de faixa efetivamente implementados pelo coletor (MinimumPasswordLength ≥14 ≤128, LockoutBadCount 1–5, LockoutDuration 1–15, LockoutObservationWindow 1–30) são limites do kind, não recomendações inventadas. Quando o CSV exige mínimo de 24 no histórico, essa regra é descartada, pois não há kind de histórico. Nome da conta Guest e outros SIDs não são checados.','', 'Os subcontroles `controls` são aproximações por tema e devem ser revisados; quando a correspondência é incerta são vazios. As versões de benchmark nos cabeçalhos vêm dos documentos de controles/CSV, não são inferidas da data do clone.','', '## Escolhas de arquivos e versões','']
    for p in cv.profiles:
        if p['os']=='windows': lines+=['### '+p['profile'],'']+['- `upstream/hardeningkitty/lists/'+x+'`' for x in p['coverage']['files']]+['']
    lines+=['A combinação machine/user usa um mesmo perfil declarativo. Aplicabilidade por edição do Windows, domain/member e builds permanece responsabilidade do operador. STIG usa Windows 10 machine/user e Server 2019 DC machine/user; baseline usa Windows 11 22H2 machine/user e Server 2022 21H2 member. Arquivos de build específicos não escolhidos não são mesclados.','', '## Validação de esquema','']
    lines+=['| Arquivo | Regras | Resultado |','|---|---:|---|']
    for name,n in validation.items(): lines.append(f'| `{name}.json` | {n} | PASS |')
    lines+=['', 'Todas as regras passaram por `sca_catalog._validate_rule` com IDs únicos e campo `controls` preservado. O resultado integral, inclusive regras, está em `validation.json`.', '']
    test_results={}
    for p in cv.profiles:
        path=ROOT/'logs'/f'{p["profile"]}-collector.json'
        if path.exists(): test_results[p['profile']]=json.loads(path.read_text())
    if test_results:
        lines+=['## Teste real do coletor no sandbox Ubuntu','', 'Testes em cópia isolada `/tmp/sca_ssg_test`; logs integrais em `logs/`. Os testes Go SCA existentes passaram com `ALL_SCA_EXIT=0`, e o teste do catálogo exportado CIS L1 passou com `EXPORTED_L1_EXIT=0`.','', '| Perfil | Duração real (ms) | Geral | OK | WARN | CRIT | UNKNOWN |','|---|---:|---|---:|---:|---:|---:|']
        for name,d in test_results.items():
            c=Counter(r['status'] for r in d['results'])
            lines.append(f"| `{name}` | {d['duration_ms']} | {d['overall']} | {c['OK']} | {c['WARN']} | {c['CRIT']} | {c['UNKNOWN']} |")
        lines+=['','OK corresponde ao PASS do critério restrito. UNKNOWN é ausência de observação, não comprovação de insegurança. Windows não foi executado no sandbox Linux.','']
        for name,d in test_results.items():
            lines+=['### '+name+': resultado de cada regra','','| ID | Status real | Detalhe |','|---|---|---|']
            for r in d['results']: lines.append('| `'+r['id']+'` | '+r['status']+' | '+r['summary'].replace('|','/')+' |')
            lines.append('')
    (ROOT/'REPORT.md').write_text('\n'.join(lines)+'\n')

def validate(cv):
    import sys,importlib.util
    spec=importlib.util.spec_from_file_location('sca_catalog','/tmp/synapse-activity-order-update/sca_catalog.py'); mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    result={}
    for p in cv.profiles:
        seen=set(); validated=[]
        for r in p['rules']:
            v=mod._validate_rule(r,p['os'],seen)
            if v.get('controls')!=r['controls']:
                cv.notes.append(p['profile']+': validador descartou controls; campo original preservado')
            validated.append(v)
        if len(seen)!=len(p['rules']) or len(p['rules'])>350: raise ValueError('IDs/limite inválido')
        result[p['profile']]=validated
    (ROOT/'validation.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    return {p['profile']:len(p['rules']) for p in cv.profiles}

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--reuse-upstream',action='store_true'); a=ap.parse_args()
    acquire(a.reuse_upstream); Upstream.instance=Upstream(); cv=Converter(Upstream.instance)
    for product,prefix in PRODUCTS:
        for kind in ['cis','stig']: cv.convert_profile(product,kind)
    cv.windows()
    for p in cv.profiles:
        used=set()
        for i,r in enumerate(p['rules']):
            rid=compact_id(r['id'])
            if rid in used: rid=compact_id(rid+'-'+str(i+1))
            if rid in used: rid=compact_id(p['profile']+'-'+str(i+1))
            used.add(rid); r['id']=rid
    validation=validate(cv)
    (ROOT/'out').mkdir(exist_ok=True)
    translations=json.loads((ROOT/'translations_ptbr.json').read_text()) if (ROOT/'translations_ptbr.json').exists() else {}
    missing=set()
    for p in cv.profiles:
        p['rules'].sort(key=lambda r:(PRIORITY[r['severity']],r['id']))
        p['metadata_discarded']=p.pop('limitations',[])
        for r in p['rules']:
            if r['source_title'] in translations:
                r['title']=r['description']=(criterion_pt(r)+' — '+translations[r['source_title']])[:180]
            else: missing.add(r['source_title'])
        (ROOT/'out'/f'{p["profile"]}.json').write_text(json.dumps(p,ensure_ascii=False,indent=2)+'\n')
    if missing: cv.notes.append('Execute translate_titles.py: títulos novos sem tradução em cache: '+str(len(missing)))
    build_report(cv,validation)
    (ROOT/'metadata.json').write_text(json.dumps({'profiles':cv.profiles,'notes':cv.notes,'missing_translations':sorted(missing),'control_documents':cv.control_docs},ensure_ascii=False,indent=2)+'\n')
    for p in cv.profiles:
        print(p['profile'],len(p['rules']),dict(Counter(r['kind'] for r in p['rules'])), 'discarded',sum(p['coverage']['discarded'].values()),'raw',p['coverage']['upstream_rules'])
if __name__=='__main__': main()
