# Arquitetura e direção visual

## Propósito e voz

Site institucional estático em português brasileiro para prestadores de serviços e pequenas empresas. Comunicar de modo verificável a organização de clientes, operação técnica, chamados, monitoramento, CRM e acompanhamento financeiro. Linguagem objetiva, sem promessas de emissão fiscal, cobranças ou baixas bancárias automáticas.

## Direção visual

Console editorial com identidade azul petróleo (`#183B56`), superfícies claras, tipografia IBM Plex Sans com fallback local e diagramas vetoriais discretos. Layout responsivo, títulos escaneáveis, foco visível, navegação por teclado e respeito a `prefers-reduced-motion`. A aparência atual usa cabeçalho horizontal, hero, cartões de capacidades, faixa de arquitetura, instalação, galeria, documentação, licença e rodapé. Não há índice lateral.

## Galeria

Preservar integralmente as 56 capturas já aprovadas e os caminhos existentes em `public/images/screenshots/`. Galeria filtrável, com exatamente uma imagem por vez, contador e botões laterais de anterior/próxima; setas do teclado também podem navegar. A aprovação existente cobre somente as 56 imagens. Novas capturas exigem sandbox isolado com dados sintéticos e banco descartável, além de aprovação explícita antes de publicação.

## Arquitetura técnica

O site é HTML semântico, CSS e JavaScript nativos, sem backend, banco, cookies ou tracking de visitantes. O produto Synapse Admin é distinto do site: aplicação Python/Streamlit, PostgreSQL e agentes Go opcionais. Agentes enviam telemetria; dispositivos SNMP são consultados via agente coletor.

Arquivos principais: `index.html`, `styles.css`, `app.js`, `public/images/screenshots/`, `requirements.md` e este documento. Documentação canônica do produto fica no repositório, em Markdown. O site permanece em preview até decisão expressa de publicação; não publicar automaticamente.
