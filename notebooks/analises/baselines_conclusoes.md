## 8. Leitura dos resultados

**1. No lab, o RF pega mais scans que os detectores clássicos.** Nas 6 sessões (110 execuções):

| Detector | Execuções | Latência mediana | Falsos alertas/h |
|---|---|---|---|
| **RF 10 s (contexto)** | **110/110** | 4,4 s | 0,07 |
| TRW por porta | 88/110 | 0 s | 1,1 (`noisy`) |
| Zeek sensível (5 portas) | 82/110 | 0 s | 0 |
| Zeek com época corrigida | 56/110 | 0 s | 0 |
| Zeek como distribuído | 20/110 | 2,2 s | 0 |
| TRW por host | 10/110 | 0 s | 0 |

- O `scan.zeek` só conta conexões TCP que falharam. Por isso ele não vê nenhum `-sU`, `-sF` ou `-sX`. Ele
  também quase não vê o `-sV`, que só toca em portas abertas.
- O TRW tem um limite parecido. Sonda em porta aberta conta como sucesso (`-sV`). Um novo scan das mesmas
  portas em menos de 5 min também não conta como primeiro contato. O TRW por host quase não vê scan vertical.
- A comparação favorece o RF. Ele treinou em scans iguais aos do teste (rodízio nas 5 sessões de treino), e
  só a `s20261205c` é inédita. Os clássicos não treinam nada.
- No Zeek standalone, o `scan.zeek` nunca fecha a época de 5 min, porque falta um `$epoch_result`. Por isso
  ele gera no máximo 1 alerta por par (scanner, vítima) na captura inteira. A correção
  (`tools/zeek/scan_epoch.zeek`) leva a detecção de 20 para 56 execuções, sem nenhum falso alerta.

**2. Na rede real, o RF v1 treinado só no lab não serve.** Ele dá 27 falsos alertas por hora no PC.
- A causa está na regra de "falha" das features. Eu desenhei essa regra no lab, onde o nginx fecha conexões
  com FIN.
  - Na internet, servidores HTTPS fecham sessões normais com RST.
  - Fluxos longos pegos no meio aparecem como "FIN sem SYN".
  - UDP para multicast (SSDP, mDNS) nunca tem resposta.
- Com isso, o modelo aprendeu que "RST do destino" significa scan. Esse risco já estava anotado, porque eu
  desenhei o normal e o teste. Agora ele está medido.

**3. A v2 corrige isso sem perder detecção.** Nela, RST e FIN só contam em fluxo curto, e o multicast sai da
conta. Escolhi a regra olhando só a 1ª metade da captura real e validei na 2ª.

| | Lab: execuções | Lab: falsos/h | Real, 1ª metade | Real, 2ª metade (validação) |
|---|---|---|---|---|
| v1 10 s | 110/110 | 0,07 | 19 | 27 |
| **v2 10 s** | **110/110** | 0,27 | 1,3 | **2,0** |
| v1 60 s | 110/110 | 0,14 | 30 | 29 |
| **v2 60 s** | **110/110** | 0,27 | 0,7 | **0** |

- O que sobra na v2 é sempre o PC mandando UDP sem resposta para dezenas de hosts externos. São o ZeroTier
  (9993) e a faixa 27000 do Steam, que mede a latência até os relays. Pelo comportamento, isso é mesmo uma
  varredura UDP horizontal. Para tirar esses alertas, o caminho é uma lista de permissões por aplicação.
  Ajustar o modelo não resolve.
- Os clássicos na rede real:
  - O Zeek dá 0 falso alerta. O motivo é o mesmo que faz ele perder metade dos scans: só olha TCP que falhou.
  - O TRW dá 5 por hora, quase tudo de broadcast NetBIOS e de UDP sem resposta do roteador.

**4. Com os scans do lab injetados no tráfego real, a v2 continua detectando tudo.** São 110 execuções por
cenário, em 6 réplicas de 3 h.

| | A: PC infectado (scanner = PC) | Acaso (controle) | B: aparelho novo na rede |
|---|---|---|---|
| **v2 10 s** | **110/110**, 4,6 s, 4,8 falsos/h | 9% | **110/110**, 4,4 s, 1,8 falsos/h |
| v2 60 s | 108/110, 34 s, 0,6 falsos/h | 0% | 110/110, 31 s, 0,5 falsos/h |
| v1 10 s | 109/110, 4,6 s, 21 falsos/h | **47%** | 110/110, 23 falsos/h |
| Zeek sensível | 86/110, 0 falsos/h | 0% | 86/110, 0 falsos/h |
| TRW por porta | 92/110, 6 falsos/h | 5% | 97/110, 5 falsos/h |

- O controle mostra por que a v1 não serve no cenário A. Metade das execuções seria "detectada" por acaso,
  porque a v1 já alerta no PC o tempo todo. Na v2, o acaso cai para 9%.
- Dos 4,8 falsos alertas por hora da v2 no cenário A, 4,3 são do PC nos 5 min depois de um scan injetado. É
  o efeito pós-scan do contexto. Num IDS real, esse alerta faz sentido, porque o PC acabou de varrer a rede.
- No cenário A, a v2 de 60 s perde 2 `-sU`. O UDP real do PC dilui a janela. A de 10 s pega todos.
- Limite: o RF já tinha visto essas 110 execuções no treino. A injeção mede só o efeito do ruído real sobre
  a detecção. Ela não diz nada sobre scans novos.

**5. O que fica deste notebook.** O detector treinado no lab funciona na rede real depois que eu ajustei a
definição de falha (v2). Na 2ª metade da captura, que não usei para ajustar nada, ele deu 2 falsos alertas
por hora na janela de 10 s e 0 na de 60 s. Com o ruído real de fundo, a v2 continua pegando 110 de 110
execuções.
- Para usar na prática:
  - rodar a v2 com a janela de 10 s para alertar e a de 60 s para confirmar;
  - manter uma lista de permissões para aplicações P2P conhecidas.
- O que ainda falta:
  - Mais tráfego real. São 3 h de uma única rede de casa num sábado, com um PC ativo e 5.800 fluxos. Uma
    rede de escritório ou de servidores teria outro perfil.
  - Treinar com normal real. Juntar normal real ao treino deve resolver o resto sem regra feita à mão.
  - Testar com scans de fora do lab. A detecção na rede real ainda depende dos scans do próprio lab. O
    próximo teste seria um scan de verdade na rede, com autorização.
