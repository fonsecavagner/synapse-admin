# Anexos e SLA nos chamados

## Anexos

- Anexos: até **20 MiB por arquivo** e **50 MiB por submissão**. Envios de resposta ao cliente: até **cinco arquivos e 12 MiB agregados**; os demais fluxos possuem seus próprios limites. Tipos aceitos: PDF, PNG/JPEG/GIF/WebP, TXT/CSV/LOG/Markdown/JSON, DOCX/XLSX/ODT/ODS e ZIP. Executáveis, HTML e SVG são bloqueados.
- O conteúdo fica em diretório privado do servidor, fora do PostgreSQL. O banco guarda metadados, hash e vínculo com o chamado.
- O nome físico é um identificador SHA-256 opaco (`<hash>.blob`); objetos de conteúdo idêntico são compartilhados, inclusive imagens. A aplicação usa diretório `0700` e arquivos `0600`.
- Configure `TICKET_ATTACHMENT_DIR` para um volume persistente, especialmente em instalação systemd. Inclua esse diretório nos backups: um dump PostgreSQL sozinho não contém bytes de anexos.
- O download só é oferecido dentro de chamado autorizado e verifica tamanho e SHA-256 antes de enviar o arquivo.

Exemplo de provisionamento:

```bash
sudo install -d -o synapse -g synapse -m 0700 /var/lib/synapse-admin/ticket_attachments
```

Configure no `.env`:

```dotenv
TICKET_ATTACHMENT_DIR=/var/lib/synapse-admin/ticket_attachments
```

O schema necessário para anexos é criado automaticamente no primeiro boot, junto com as demais tabelas do sistema. Esta distribuição não contém scripts para alterar schema histórico.

## SLA do cliente

O campo `SLA` do cliente é apresentado no cabeçalho e no detalhe do chamado. O sistema calcula prazo quando encontra uma duração numérica explícita em minutos, horas ou dias — por exemplo, `30 minutos`, `4 horas` ou `2 dias` — a partir da data de criação do chamado, usando o relógio/fuso do servidor. Rótulos de cobertura como `24x7` não definem duração e não geram vencimento.

O sistema não possui calendário comercial para calcular horas/dias úteis. Textos contendo `úteis`/`uteis` ou `business hours` são ignorados para vencimento. Durações inválidas, zero, superiores a 365 dias ou datas inválidas também não geram prazo.

Quando o prazo explícito expira, o chamado recebe a marcação `sla_overdue`; o status nunca é alterado pelo cálculo. O responsável conectado recebe um alerta e o detalhe do chamado exibe o prazo vencido. Um administrador pode remover a marcação; a limpeza fica persistida e impede que a mesma ocorrência seja marcada novamente automaticamente.
