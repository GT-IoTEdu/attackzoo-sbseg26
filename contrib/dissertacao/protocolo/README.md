# Protocolo analítico da dissertação

> **Nota sobre a numeração (06/10/2026):** as questões de pesquisa foram
> renumeradas no texto da dissertação. A atual QP6 (atributos) corresponde à
> QP4 citada em `PROTOCOLO_ANALITICO_V1.md`, e a atual QP4 (fidelidade e
> transferência) corresponde à antiga QP6; a QP5 não mudou. O arquivo do
> protocolo não foi editado porque seu SHA-256 é verificado pelas auditorias de
> `analises/preparacao_qp4/`.

Este diretório contém o congelamento metodológico das análises que respondem às
QP5 e QP6. A versão corrente é a **v1.1**, congelada em 06/09/2026 após a
decisão metodológica autorizada pelo orientador de usar exclusivamente os três
ambientes IDS novos e limpos. Em 08/09/2026 foi feita uma reconciliação
administrativa, sem mudança metodológica, para distinguir o commit histórico do
corpus do checkout operacional descendente usado na campanha benigna.
Em 09/09/2026, as janelas e os limiares das regras agregadas da A1 foram
congelados como artefato operacional subordinado à v1.1, sem acesso à validação
ou ao teste protegido.
Na mesma etapa, o primeiro piloto restritivo `L1/run01` foi materializado e
auditado, preservando separadamente pares elegíveis, controles benignos e
indisponibilidades estruturais.

## Arquivos

| Arquivo | Função |
|---|---|
| `PROTOCOLO_ANALITICO_V1.md` | Especificação científica e regras de decisão. |
| `configuracao_analitica_v1.json` | Parâmetros operacionais consumíveis pelos pipelines. |
| `taxonomia_ataques.csv` | Mapeamento prévio dos 60 ataques para família, serviço, protocolo e MITRE ATT&CK. |
| `validar_protocolo.py` | Verificação local da cobertura, dos splits e da proveniência. |

O Markdown registra a justificativa científica e o JSON registra os parâmetros
exatos. Uma divergência entre eles é erro de protocolo e deve ser corrigida por
uma nova versão, nunca silenciosamente durante a análise.

## Validação

Na raiz do repositório da dissertação:

```bash
python3 -B protocolo/validar_protocolo.py
```

Para conferir também o commit e os metadados do AttackZoo local:

```bash
python3 -B protocolo/validar_protocolo.py \
  --attackzoo-root ../attackzoo-sbseg26 \
  --strict-provenance
```

O validador não escreve arquivos. A opção estrita falha se o catálogo, o corpus,
o commit histórico ou o checkout operacional do AttackZoo divergirem das
referências congeladas.

## Controle de mudanças

- Correções puramente editoriais podem permanecer na v1.1.
- Qualquer alteração em corpus, split, rótulo, taxonomia, pré-processamento,
  métrica, limiar ou semântica de detecção exige uma nova versão e uma entrada
  explícita no histórico do protocolo.
- Depois do primeiro acesso analítico à `run05`, nenhuma regra substantiva pode
  ser alterada; uma exceção deve ser declarada como análise exploratória e não
  substitui o teste final congelado.
