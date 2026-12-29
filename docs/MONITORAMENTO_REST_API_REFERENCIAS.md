# Referências para monitoramento via API REST

Revisado em 20/12/2026; documentação oficial dos fornecedores. Estas referências orientam conceitos e segurança, não reutilização de código.

## Referência: Checkmk — HTTP agent e special agents

A comparação abaixo não indica integração ou reutilização de código do produto. O tipo nativo **HTTP agent** documenta URL, métodos GET/POST/PUT/HEAD, query fields, cabeçalhos, autenticação (incluindo Basic), exigência de códigos HTTP, seleção de corpo/cabeçalhos e verificação TLS do peer e hostname. A documentação orienta não inserir usuário/senha na URL. Para valores no JSON, o pré-processamento permite JSONPath; itens dependentes podem separar valores e triggers avaliam estados. Este projeto implementa um subconjunto intencionalmente restrito: HTTPS GET, sem redirect ou corpo de requisição, Basic/Bearer protegido, JSON Pointer e limites configurados por campo.


## Referência: Checkmk — active checks e special agents

Os active checks documentados focam disponibilidade, resposta/status HTTP, certificados e checks de rede. Para APIs arbitrárias, a documentação de special agents mostra coleta REST/JSON e formulário de parâmetros, com possibilidade de uso do password store; check plugins podem emitir múltiplos resultados de serviço e métricas com limiares. Assim, APIs arbitrárias não são um formulário universal idêntico ao HTTP agent do ferramenta de monitoração de mercado; variam conforme o special agent e plugin.


## Segurança relevante

Manter TLS e validação do hostname; não passar credenciais na URL nem em argumentos de processo; não seguir redirects automaticamente; limitar host de destino, métodos, timeout, tamanho da resposta e concorrência; proteger segredos em repouso e nunca mostrar corpo integral da API em logs. API HTTP 2xx não prova saúde funcional: cada campo extraído deve ser validado e associado a um item independente.
