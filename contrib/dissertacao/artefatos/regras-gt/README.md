# Identificadores do conjunto institucional de regras

Arquivos da frente B que citam as assinaturas e políticas do conjunto institucional do GT-IoTEdu pelos seus
identificadores: SID, mensagem, arquivo de origem e nome da notificação do Zeek. Eles permitem conferir o mapeamento
confirmatório entre assinaturas e ataques e o falso positivo de cada assinatura.

**Não contêm o texto nem a lógica das regras**, que continuam privados. No `FP_INSTITUCIONAL_RESULTADO.md`, os
exemplos que citavam trechos das regras foram reescritos pelo efeito, no mesmo nível de detalhe da dissertação.

## Conteúdo

| Arquivo | O que é |
|---|---|
| `analises/ids/mapeamento/` | Mapeamento proposto, revisão manual e suplemento do Zeek (assinatura → ataque → desfecho), com os scripts que os geram |
| `analises/ids/mapeamento_confirmatorio_v1.json` | Mapeamento confirmatório usado na avaliação da condição institucional |
| `analises/ids/mapeamento_ajustada_b7_v1.json` | Mapeamento da condição ajustada (institucional mais regras novas) |
| `analises/ids/b6_diagnostico.py` | Diagnóstico das não detecções por ataque e motor |
| `analises/ids/comparacao_ambientes/assinaturas_observadas.csv` | Assinaturas observadas em cada ambiente de execução |
| `analises/ids/resultados_semanticos/fp_institucional/` | Falso positivo do conjunto institucional por assinatura e por caso, e o relatório do resultado |
| `protocolo/criterio_fp_institucional.md` | Critério pré-registrado da medição do falso positivo institucional |

## Como usar com os scripts

Os caminhos dentro desta pasta espelham os originais. Para que os scripts de `analises/ids/` os encontrem, copie o
conteúdo desta pasta para a raiz de `contrib/dissertacao/`:

```
cp -r artefatos/regras-gt/analises artefatos/regras-gt/protocolo .
```

A reexecução dos motores com a condição institucional continua dependendo do conjunto de regras, que não é público.
