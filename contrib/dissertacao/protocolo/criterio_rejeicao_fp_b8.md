# Protocolo B8 — Critério de rejeição de regra por falso positivo (FIXADO)

Fixado em 2026-11-05, **antes** de medir a condição ajustada (GT + regras B7) sobre a
campanha benigna. Cumpre a exigência da proposta (§6): "o limiar de rejeição de regras é
fixado no protocolo antes do desenvolvimento da condição ajustada".

## Superfície de medição
- Campanha benigna: 9 serviços × 3 perfis de carga (baixo/médio/alto) × 5 repetições = 135 casos.
- **Unidade de decisão:** por **regra B7**, sobre os **15 casos benignos do serviço pareado**
  (3 perfis × 5 reps). O pareamento regra→serviço segue o serviço do ataque que motivou a regra.
- **Alerta pertinente:** alerta **não-diagnóstico** (exclui ruído de decoder/preproc, via as
  `diagnostic_rules` já usadas no parser semântico) atribuído ao tráfego benigno.

## Grandezas (as declaradas na proposta)
- **X** = proporção de casos benignos em que a regra dispara alerta pertinente.
- **Y** = alertas por minuto da regra no caso benigno (intensidade).

## Critério de rejeição (DECIDIDO)
1. **Rejeição dura — perfis baixo e médio (uso leve/normal):** rejeita a regra se dispara
   alerta pertinente em **mais de 10%** dos casos benignos de baixo+médio do serviço pareado
   (tolera-se ≤ 1 *fluke* em 10 casos; zero absoluto foi considerado irreal para o cenário).
2. **Flag-e-documenta — perfil alto (carga pesada porém legítima):** disparo **apenas no alto**
   NÃO rejeita automaticamente; é **sinalizado e documentado** (trade-off conhecido: distinguir
   carga legítima intensa de ataque só por taxa é limitação reconhecida). Rejeita apenas se for
   **sistemático** (≥ 3/5 repetições do alto).
3. **Teto de intensidade — Y (qualquer perfil):** rejeita se **qualquer** caso benigno gera
   **> 5 alertas/min** da regra (pega regras "por pacote"/sem `detection_filter` que inundam;
   uma sessão benigna não deve gerar fluxo de alertas).
4. **FP cruzado** (regra disparando no benigno de um serviço que **não** é o seu): **registrar**
   e tratar como **sinal de regra larga**; **não** rejeita automaticamente (o pareamento é por serviço).

## Saídas da regressão B8 (a produzir)
Matriz da condição ajustada + **alertas/min** e **proporção dos 135 casos com alerta pertinente**,
discriminados por **serviço, perfil e motor**. Para cada regra B7: veredito (manter / rejeitar /
flag-alto) com a evidência (X por perfil, Y, FP cruzado).
