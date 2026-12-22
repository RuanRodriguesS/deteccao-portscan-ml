## 5. Leitura dos resultados

**1. O contexto de 5 min acaba com o falso positivo do `noisy`.** No teste inédito (`s20261205c`), com RF,
treino abd+dif e janela de 10 s:

| Features | F1 | Execuções | Janelas de scan perdidas | FP/h (`noisy`) |
|---|---|---|---|---|
| sem tamanho | 0,951 | 24/24 | 8 (todas do Python lento) | 4,8 (4,8) |
| **sem tamanho + contexto** | **0,987** | **24/24** | **5** (todas do Python lento) | **0,0** (0,0) |

- No `noisy`, o `ctx_fail_pairs` fica entre 0 e 2, porque o `stale_client` repete as mesmas portas
  fechadas. No scan lento em Python, a mediana é 15. No `-sS -T1`, é 15,5.
- O contexto também melhora o recall. O scan lento passa a perder 5 janelas em vez de 8.
- As features de contexto viram as mais importantes do RF: `ctx_fail_pairs`, `ctx_fail_frac` e
  `ctx_fail_per_pair`, junto com `frac_rst_any` e `frac_syn_noack`.
- O `monitor2` também tem 2 portas fechadas fixas e fica com `ctx_fail_pairs` = 2. O RF não confunde esse
  perfil com scan, com ou sem contexto.

**2. O ganho se repete no rodízio das 5 sessões de treino.** Então ele não depende da `s20261205c`. Na
janela de 10 s, o F1 médio vai de 0,936 para 0,985. O FP do `noisy` cai de 3,3 por hora para 0 em todas as
sessões. Na `s20261205a`, a execução que escapava passa a ser detectada (13 de 13).

**3. Efeito colateral: o host misto fica "suspeito" por até 5 min depois de varrer.** As janelas normais
do `.17` ou do `.53` logo depois de um scan do próprio IP herdam o contexto do scan. O `ctx_fail_pairs`
delas tem mediana 60 e chega a 317.
- No teste, o RF com contexto não marca nenhuma delas. O XGB marca 10.
- No rodízio, isso aparece na `s20261205b`: 1,8 alerta por hora no RF de 10 s.
- Num IDS real, isso é aceitável. O alerta continua sobre um IP que acabou de fazer um scan. Só que a regra
  de rótulo por fluxo conta esses alertas como falso positivo.

**4. Detector final: RF sem tamanho + contexto, com janelas de 10 s e 60 s.** No teste inédito, com falsos
alertas contados por (IP, minuto):

| Regra | Execuções | Latência mediana | p90 | máx | Falsos alertas/h |
|---|---|---|---|---|---|
| **10 s** | 24/24 | **4,5 s** | 8,9 s | 28,9 s | **0** |
| 60 s | 24/24 | 28,9 s | 49,9 s | 58,3 s | 0 |
| 10 s E 60 s | 24/24 | 28,9 s | 49,9 s | 58,3 s | 0 |
| 10 s OU 60 s | 24/24 | 4,5 s | 8,9 s | 28,9 s | 0 |

- Com o contexto, a janela de 60 s deixa de ser necessária. A de 10 s sozinha já dá 0 falso alerta e
  alerta 6 vezes mais rápido. A latência máxima (28,9 s) é do Python lento, que precisa de algumas sondas
  até o contexto acumular.
- Sem o contexto, a combinação "10 s E 60 s" também zera os falsos alertas. Só que a latência mediana sobe
  para 29 s.
- Recomendo o RF sem tamanho + contexto na janela de 10 s. O modelo de 60 s pode rodar em paralelo como
  segunda opinião, para confirmar alertas em redes mais ruidosas.

**Limites**
- O teste é pequeno: 24 execuções e 2,5 h de tráfego normal. Com 0 falso alerta observado, o intervalo de
  95% ainda admite até 1,2 por hora (regra do 3 dividido por 2,5 h).
- O contexto é fixo em 5 min. Um scan mais lento que isso (menos de 3 sondas em 5 min) volta a parecer
  com o `noisy`.
- Eu desenhei o treino e o teste. O `noisy` e o `monitor2` são regulares. Um tráfego normal real com falhas
  espalhadas, como clientes batendo em vários serviços fora do ar, pode inflar o `ctx_fail_pairs`.
