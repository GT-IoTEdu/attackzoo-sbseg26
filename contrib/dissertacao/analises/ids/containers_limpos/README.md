# Contêineres limpos para comparação dos IDSs

Este diretório define um ambiente paralelo ao utilizado originalmente no
AttackZoo. Ele não altera as imagens anteriores nem importa regras ou políticas
personalizadas delas. O objetivo é distinguir comportamento nativo/upstream de
problemas introduzidos pela configuração experimental.

## Ambiente fixado

| Motor | Imagem upstream fixada | Perfil derivado local |
|---|---|---|
| Snort 3.10.0.0 | `ciscotalos/snort3@sha256:f15f...322f` | regras internas e `snort3-community.rules` da imagem |
| Suricata 8.0.6 | `jasonish/suricata:8.0.6@sha256:cc7f...4cd9` | Emerging Threats Open com SHA-256 fixado |
| Zeek 8.2.2 | `zeek/zeek:8.2.2@sha256:703f...5928` | política `local.zeek` distribuída pelo projeto |

Os digests completos, IDs das imagens derivadas, caminhos e hashes estão em
`ambiente_ids_limpos_v1.json`. O executor usa os IDs, e não as tags locais; uma
imagem reconstruída ou substituída não passa despercebida.

Fontes upstream: [Cisco Talos Snort 3](https://hub.docker.com/r/ciscotalos/snort3),
[Suricata](https://hub.docker.com/r/jasonish/suricata) e
[Zeek](https://hub.docker.com/r/zeek/zeek).

## Decisões de configuração

- O Snort upstream disponível é 3.10.0.0, enquanto a imagem anterior era
  3.9.7.0. Essa diferença será explicitada como possível fator de versão.
- O Snort habilita regras internas e o arquivo comunitário fornecido pelo
  próprio contêiner. Ele ainda requer uma cópia temporária Ethernet porque não
  possui codec para SLL2; os MACs sintéticos não podem embasar resultados L2.
- O Suricata usa o `suricata.yaml` upstream, com redes privadas como `HOME_NET`,
  e um snapshot ET Open. O Dockerfile verifica o hash do snapshot e aborta se o
  feed remoto tiver mudado. O cache MPM foi desativado para permitir execução
  não privilegiada e evitar escrita interna.
- O Zeek carrega apenas a política local upstream. Nenhum detector de DDoS,
  exfiltração, beaconing ou protocolo criado para a imagem anterior está
  presente.
- Snort e Suricata recebem `-k none` no replay por causa de checksums afetados
  por offload na captura. Regras explícitas de decoder continuam podendo gerar
  eventos, que devem ser classificados como anomalia antes da avaliação
  semântica.
- Todos os replays usam `--network none`, usuário do host, PCAP somente para
  leitura e diretório de saída separado.

## Construção e verificação

Na raiz do repositório `Overleaf`:

```bash
./analises/ids/containers_limpos/construir_imagens.sh
python3 -B analises/ids/containers_limpos/validar_imagens.py
```

O snapshot ET Open é deliberadamente travado. Se o provedor publicar outro
conteúdo no mesmo endereço, a construção do Suricata falhará na verificação de
SHA-256. Nesse caso deve-se criar uma versão `v2`, registrar o novo snapshot e
nunca sobrescrever silenciosamente este inventário.

## Smoke test ou comparação integral

O mesmo controlador retomável aceita o inventário limpo. Para validar sem
executar:

```bash
python3 -B analises/ids/executar_piloto_ids_desassistido.py \
  --environment-file analises/ids/containers_limpos/ambiente_ids_limpos_v1.json \
  --output-dir analises/ids/execucoes/comparacao_limpa_l1_run01 \
  --dry-run
```

Para repetir somente o caso do smoke test:

```bash
python3 -u -B analises/ids/executar_piloto_ids_desassistido.py \
  --environment-file analises/ids/containers_limpos/ambiente_ids_limpos_v1.json \
  --attack iot_xrce_dds_malformed_inject \
  --output-dir analises/ids/execucoes/smoke_limpo_xrce_v1
```

Para processar os mesmos 12 PCAPs da comparação original no `tmux`:

```bash
tmux new -s piloto-ids-limpos
cd /home/leonardo/Dissertacao/Overleaf
mkdir -p analises/ids/execucoes
set -o pipefail
python3 -u -B analises/ids/executar_piloto_ids_desassistido.py \
  --environment-file analises/ids/containers_limpos/ambiente_ids_limpos_v1.json \
  --output-dir analises/ids/execucoes/comparacao_limpa_l1_run01 \
  2>&1 | tee analises/ids/execucoes/comparacao_limpa_controle.log
```

As saídas permanecem sob `analises/ids/execucoes/`, já ignorado pelo Git. O
resultado do primeiro smoke test está em `RESULTADO_SMOKE_LIMPO.md`; a execução
integral e sua leitura semântica estão registradas em
`../comparacao_ambientes/RELATORIO_COMPARACAO_AMBIENTES.md`.
