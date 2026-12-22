# Textos de licenças de terceiros

Os arquivos neste diretório preservam os avisos/licenças upstream das bibliotecas de código aberto identificadas no inventário de `THIRD_PARTY_NOTICES.md`.

- Os arquivos no nível superior contêm os textos das licenças dos módulos Go identificados pelos metadados dos binários e da biblioteca padrão Go, incluindo `golang.org/x/crypto` usado pelos checks SSH.
- `python/` contém textos upstream das licenças das dependências Python diretas, sincronizados às versões registradas nos nomes dos arquivos e fixadas em `requirements.lock`. Instalações feitas apenas com as faixas de `requirements.txt` podem resolver versões diferentes e devem conferir os avisos correspondentes.
- Os módulos Python e Go não são reclassificados como AGPL por seus próprios avisos; são dependências permissivas distribuídas sob as licenças upstream listadas.
