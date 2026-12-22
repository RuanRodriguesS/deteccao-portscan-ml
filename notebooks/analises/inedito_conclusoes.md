## 4. Leitura dos resultados

**1. O treino diverso funcionou.** O ganho aparece justamente onde o teste é novo. Os números abaixo são
da janela de 10 s. O recall conta só as 31 janelas dos scans novos do `.17`.

| Modelo (features) | treino abd: F1 | treino abd: recall novos | treino abd+dif: F1 | treino abd+dif: recall novos | FP/h abd+dif (sem `noisy`) |
|---|---|---|---|---|---|
| RF (todas) | 0,92 | 3/31 | **0,95** | 23/31 | 4,8 (0,0) |
| RF (sem tamanho) | 0,92 | 10/31 | **0,95** | 23/31 | 4,8 (0,0) |
| XGB (todas) | 0,48 | 5/31 | **0,94** | 25/31 | 7,6 (2,8) |
| XGB (sem tamanho) | 0,48 | 10/31 | **0,94** | 26/31 | 8,8 (4,0) |
| Isolation Forest | 0,85 | 4 a 9/31 | 0,83 | 9/31 | 14 (4 a 7) |
| limiar `n_dst_ports ≥ k` | 0,67 | 2/31 | 0,66 | 1/31 | 0 |

- Com o treino diverso, RF e XGB detectam as 24 execuções. Isso inclui as 4 ferramentas que o treino nunca
  viu: `nc -z` em 20 hosts, connect em Python lento e aleatório, bloco `-sT -T2` e connect em Python com
  32 threads.
- No treino abd, o XGB erra o `monitor2` inteiro. Ele marca as 352 janelas desse perfil, porque nenhuma
  janela normal do treino tinha mais de 1 destino. Com abd+dif, o número cai para 7 a 10. É o mesmo erro
  da sessão difícil, e o treino diverso corrige.
- O RF treinado só em abd parece bom no F1 geral (0,92), mas engana. Das 31 janelas novas, ele pega só 3
  com todas as features e 10 sem as de tamanho. O F1 alto vem das 170 janelas da Kali v2, que repetem o
  treino. Com todas as features, ele perde o `nc_sweep_h`.
- O scan lento em Python é o mais difícil. Ele manda 30 sondas em 6 min, 1 ou 2 por janela de 10 s, e
  ocupa 27 janelas. As 8 janelas que o RF abd+dif perde são todas dele. O XGB sem tamanho perde 5. O RF
  acerta as 170 janelas da Kali v2. A execução lenta ainda conta como detectada, porque pelo menos uma
  janela dela foi pega.

**2. Sem as features de tamanho, o resultado fica igual ou melhor.** No treino abd+dif, o RF tem F1 0,951
nos dois casos. O XGB vai de 0,940 para 0,936 e pega 1 janela nova a mais. O tamanho dos pacotes é a
impressão digital do nmap (SYN de 60 bytes). Por isso recomendo o modelo sem tamanho: ele não depende da
ferramenta.

**3. O melhor resultado do projeto até aqui é o RF sem tamanho na janela de 60 s.** Treinado em abd+dif,
ele tem F1 **0,974**, detecta 24 das 24 execuções e dá 0 falso positivo. A janela de 60 s junta as sondas
do scan lento e dilui o `noisy`. O custo é a demora: a detecção pode levar até 60 s.

**4. O falso positivo que sobra é o `noisy` (`stale_client`).** No RF, todos os falsos positivos vêm dele:
12 janelas em 2,5 h. Cada uma tem um único fluxo SYN→RST para uma porta fechada, igual a uma sonda de scan
lento. Em 10 s, só dá para separar esse caso olhando as janelas anteriores do mesmo IP.

**5. Os hosts mistos continuam sem falso positivo.** O `browser` (`.17`) e o `kali53` (`.53`) tiveram 0
falso positivo no RF e no XGB treinados em abd+dif. O IP não é feature, e o modelo não aprendeu que "`.17`
é scan".

**6. Os modelos de anomalia ficam para trás.** O Isolation Forest fica em F1 0,83, perde `-sV` e `-sU` e
quase não pega o scan lento. O autoencoder marca o `browser` e o `monitor2` inteiros. Treinar só com
tráfego normal não basta quando o normal novo (vários destinos em paralelo) foge do que o modelo viu.

**Limites desta avaliação**
- São só 4 execuções novas, uma de cada ferramenta. A contagem por execução diz pouco com tão poucos casos.
- A Kali v2 repete os scans de a, b e d. Ela só confere que nada piorou (20 de 20 no RF e no XGB).
- Eu desenhei as sessões `s20261205a` e `s20261205b` do treino e também a de teste. As ferramentas do teste
  são novas, mas a ideia de "monitor" e de "host misto" já estava no treino.

**Próximos passos**
- Usar o RF sem as features de tamanho, treinado em abd+dif, com janelas de 10 s e de 60 s em paralelo. A
  de 10 s detecta rápido, e a de 60 s confirma com 0 falso positivo.
- Para o `noisy`: features de contexto por IP, como as janelas anteriores ou a contagem de SYN→RST em 5 min.
- Gravar uma nova sessão de teste com scans ainda mais lentos (1 sonda por minuto) e com outro sistema
  operacional gerando o tráfego normal.
