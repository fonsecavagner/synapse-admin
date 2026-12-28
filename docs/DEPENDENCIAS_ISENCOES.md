# Isenções temporárias da auditoria de dependências (pip-audit)

O workflow **Supply-chain checks** (`.github/workflows/supply-chain.yml`) roda `pip-audit -r requirements.lock --strict` a cada push. Uma isenção (`--ignore-vuln`) só deve existir quando **não há versão corrigida publicada** e o risco para o Synapse for **baixo ou nulo**, sempre com revisão marcada. O teste `tests/test_supply_chain_ignores.py` falha se aparecer uma isenção que não esteja nesta tabela ou se o pacote isentado passar a ter versão corrigida no lock.

| Isenção | Pacote | Publicada | Motivo | Impacto no Synapse | Condição para remover |
|---|---|---|---|---|---|
| `GHSA-rr9w-vmjp-9cg9` (CVE-2026-137940) | Pillow ≤ 13.0.0 | dez/2026 | "ImageMath integer division and modulo can trigger a hardware exception"; sem correção publicada (13.0.0 é a última) | O código não usa `ImageMath` (conferido por teste). O Pillow é usado só para redimensionar/converter imagens enviadas pelo usuário | Sair a Pillow 13.0.1 ou superior: atualizar `requirements.txt`, `requirements.lock` (com hashes) e `THIRD_PARTY_LICENSES`, rodar `pip-audit` sem a isenção e remover esta linha |

## Como adicionar ou remover

1. Adicione a linha no workflow com um comentário curto, ou remova-a.
2. Atualize esta tabela no mesmo commit.
3. Rode `python -m pytest tests/test_supply_chain_ignores.py` e, se possível, `pip-audit -r requirements.lock --strict --ignore-vuln <ID>` localmente.
4. Isenções não podem esconder outras CVEs: o `--strict` continua derrubando o check para qualquer outra vulnerabilidade.
