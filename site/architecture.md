# Arquitetura e direção visual

## Objetivo

Site oficial em português brasileiro para apresentar o Synapse Admin, permitir consulta da documentação técnica e encaminhar visitantes ao repositório GitHub. O site é informativo; não replica a aplicação administrativa e não coleta credenciais.

## Direção aprovada

**Console editorial**: documentação aberta, clara e precisa, com tipografia editorial e diagramas técnicos discretos. Fonte principal IBM Plex Sans, com fallback local.

- **Princípios:** leitura escaneável, navegação previsível, conteúdo rastreável ao projeto e acessibilidade por teclado/contraste.
- **Cores:** azul petróleo `#183B56` para identidade e ações; fundos claros e superfícies `#E9F1F5`; tons neutros para leitura longa.
- **Composição:** cabeçalho editorial, índice lateral em telas amplas e conteúdo em coluna de leitura; navegação móvel recolhível.
- **Elementos de assinatura:** marca tipográfica Synapse Admin; linhas e nós discretos para sugerir infraestrutura; blocos de código com contraste e cópia acessível.
- **Interação:** links com destinos explícitos, navegação por páginas, busca local na documentação, carrossel com botões anterior/próxima e estados de foco visíveis.
- **Movimento:** transições curtas e não essenciais; respeitar `prefers-reduced-motion`.
- **Voz:** objetiva, técnica e acolhedora. Exemplos: “Entenda a arquitetura antes de instalar.” e “Consulte cada configuração pelo nome.”
- **Marca:** Synapse Admin é uma ferramenta de gestão e monitoramento para prestadores de serviços e pequenas empresas; personalidade direta, prática e confiável.

Não foram incorporadas imagens de bancos de imagens. A galeria usa as 56 capturas fornecidas pelo usuário, que confirmou ter editado os dados que não deseja divulgar e autorizou expressamente sua publicação pública. Essa autorização cobre apenas esse conjunto; novas imagens exigem aprovação. A identidade usa CSS e elementos vetoriais próprios para evitar ativos com marcas d’água ou licenças incertas.

## Arquitetura técnica

- Site estático em HTML semântico, CSS e JavaScript nativo. Sem contas, API, banco, cookies ou serviços externos de backend.
- Runtime de desenvolvimento: servidor HTTP estático Python na porta 3000, iniciado e supervisionado pelo runtime Webdev.
- Documentação no projeto Synapse Admin continua em Markdown versionável no repositório; as páginas do site são uma camada de navegação e resumo com links para os arquivos canônicos no GitHub.
- O endereço do repositório é `https://github.com/fonsecavagner/synapse-admin`.
- Rota principal `/`; demais documentos podem usar páginas estáticas em diretórios próprios e links para o repositório.
- Arquivos principais: `index.html`, `styles.css`, `app.js`, `public/manus-routes.json`, `requirements.md` e este arquivo.
- Galeria estática categorizada com 56 capturas aprovadas, uma visível por vez em carrossel com controles laterais; sem upload, backend ou rastreamento.
- Não publicar automaticamente. O projeto está em Preview até decisão de publicação e visibilidade.
