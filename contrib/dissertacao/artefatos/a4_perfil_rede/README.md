# A4 — Perfil de referência de rede (Cluster Nacional RNP / MENTORED)

Fonte: Wangham et al. (2024), *Testbeds para Pesquisa Experimental em
Cibersegurança: Da Teoria à Prática*, Minicursos SBRC 2024, cap. 5,
Figura 5.2 (p. 193) e Figura 5.1 (p. 192). Arquivo local: `../../Capítulo5.pdf`.

## Arquivos

- `latencias_rede_ipe.csv` — matriz 27×27 de latências (ms, arredondadas) entre
  PoPs da Rede Ipê. Linha = origem ("De"), coluna = destino ("Para").
- `extrair_matriz.py` — script de extração. A Figura 5.2 é vetorial: os números
  foram lidos do texto embutido no PDF (`pdftotext -bbox`, página 8 do arquivo) e
  atribuídos à célula pela posição, sem OCR. Todas as 729 células foram
  preenchidas, com diagonal zero.

Reproduzir:

```sh
pdftotext -f 8 -l 8 -bbox ../../Capítulo5.pdf p8.html && python3 extrair_matriz.py
```

## PoPs com nó do cluster (leitura da Figura 5.1 — conferir)

Ícones de servidor no mapa: PA (Belém), CE (Fortaleza), RN (Natal),
PB (Campina Grande), PE (Recife), BA (Salvador), DF, GO, MG, ES, RJ, SP, PR, SC,
RS. São 15 locais, contra "12 capitais" no texto do capítulo (p. 191). Campina
Grande não é capital, e o ícone perto de Fortaleza/Teresina foi atribuído a CE. A
divergência deve ser resolvida antes de fixar os cenários.

## Resumo derivado (recorte de 15 PoPs, 105 pares, RTT simetrizado)

- Mínimo: 3 ms (DF–GO, PB–PE, PB–RN)
- Mediana: 30 ms (ex.: CE–DF, PE–MG, RN–DF)
- Máximo: 99 ms (PA–SP); seguintes: PA–SC 79, PE–PR 75, ES–PR 75, ES–SP 70
- Matriz completa: máximo 173 ms (AC→RR); 7 pares com assimetria > 10 ms, todos
  envolvendo AC, AM, RO ou RR (fora do recorte do cluster)
