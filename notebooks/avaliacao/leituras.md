## 00

- No laboratório o problema fica quase resolvido: 110 de 110 scans e F1 0,99. Fora do lab, o modelo continua achando os scans. O que piora é o número de falsos alertas.
- O teste mais honesto é o 08. A rede é de outra organização, os scans são de outra equipe e nada dela entrou no treino. O modelo acha 9 de 10 rodadas, com F1 por janela de 0,70 e 6,6 falsos alertas por hora.
- Pôr tráfego normal da casa no treino cortou os falsos alertas no CIC. Na sexta, eles caíram de 13,2 para 6,6 por hora. Na segunda, de 39,6 para 5,9. O custo aparece no 06: o modelo deixou de ver um dos 5 scans reais da casa.
- Os testes 07 e 10 provam menos do que parecem, porque quase todos os scans misturados ali já estavam no treino.

## 01

- O RF com 25 features acerta tudo na janela de 10 s (F1 1,000). Isso mostra que o problema está fácil demais. Três das cinco features que mais pesam são de tamanho. O SYN que o scanner monta tem 60 bytes, e o SYN normal do sistema tem 74. Boa parte do acerto vinha de reconhecer a ferramenta.
- Sem as features de tamanho, o modelo ainda acha os 60 scans, mas dá 3,4 falsos alertas por hora. Todos vêm do perfil `noisy`, que tenta portas fechadas de propósito.
- A regra simples de contar portas perde todos os `-sS -T1`, que são lentos, e todos os `-sV`, que testam poucas portas.
- Limite: treino e teste têm os mesmos 10 tipos de scan e os mesmos perfis. O rodízio mede se o resultado se repete. Ele não mede generalização.

## 02

- O melhor é o RF sem as features de tamanho. Ele acha 10 de 13 scans, com F1 0,86 e 4 falsos alertas por hora. Todos os falsos alertas vêm do `noisy`.
- Os 3 scans que ele perde são horizontais com poucas portas (`h_sS_445`, `h_sT_3p`, `m_sT_h3p`). Eles varrem muitos alvos em 1 a 3 portas. O treino só tinha scans verticais.
- O RF com as features de tamanho cai mais (F1 0,76). Os 4 scans que ele perde são `-sT`. Esse tipo usa a conexão normal do sistema e não tem a impressão digital do scanner.
- O XGBoost e a regra de portas confundem o `monitor` com um scan. Esse perfil checa vários serviços de tempos em tempos. No treino, nenhum tráfego normal falava com vários destinos.

## 03

- O treino diverso e o contexto funcionam juntos. Com os dois, o RF acha 24 de 24 scans, com F1 0,987 e nenhum falso alerta em 2,5 h.
- Cada um sozinho não basta. Só o contexto, com o treino antigo, sobe os falsos alertas para 9,2 por hora. Só o treino diverso fica em 4,8.
- O modelo detecta as 4 ferramentas inéditas. Ele perde 5 janelas, mas todo scan tem pelo menos uma janela detectada.
- Limite: zero falso alerta em 2,5 h ainda é compatível com até 1,2 por hora. E fui eu que desenhei o treino e o teste.

## 04

- Nos mesmos pacotes, o RF acha 110 de 110 scans. O melhor clássico é o TRW por porta, com 88. O Zeek sensível acha 82.
- O Zeek não vê `-sU`, `-sF` nem `-sX`, porque só conta conexões TCP que começam com SYN e falham. O TRW quase nunca vê o `-sV`, que testa poucas portas, e a maioria delas responde.
- O Zeek não deu nenhum falso alerta. O RF deu 0,3 por hora.
- No lab, v1 e v2 empatam. A regra da v2 só faz diferença na rede real (notebook 05).
- Limite: o RF treinou neste mesmo ambiente, e o Zeek e o TRW não. A comparação justa fica no notebook 08.

## 05

- As duas versões detectam os 5 scans de verdade na janela de 10 s.
- A v1 não serve para a rede de casa: dá 23 falsos alertas por hora. Na internet, servidores encerram conexões normais com RST. No lab, isso quase só acontecia em scan.
- A v2 resolve quase tudo com duas regras. Ela dá 1,7 falso alerta por hora em 05/12 e zero em 14/12.
- O scan mais fraco é o `-sU` em 20 portas UDP. A probabilidade dele ficou em 0,59, perto do limiar.
- Limite: são 5 scans, um alvo e cerca de 4 h de tráfego normal.

## 06

- Com a casa no treino, a v1 cai de 23 para 0 falso alerta por hora, sem nenhuma regra manual. Só que ela passa a perder 2 dos 5 scans, o `-sU` e o `-sV`.
- Na v2 o ganho é pequeno: de 1,7 para 1,3 por hora. Ela perde o `-sU`, com probabilidade 0,44.
- A explicação provável está em jogos e VPN. Esses programas mandam muito pacote UDP sem resposta. O modelo aprende que isso é normal e fica mais tolerante com o scan UDP.
- Um limiar de 0,40 recuperaria o `-sU` na v2. Só que escolher o limiar olhando o teste não vale como resultado. Falta um dia de captura separado só para isso.

## 07

- A v2 acha os 110 scans nos dois cenários, em cerca de 4,5 s. Na janela de 10 s, o F1 fica em 0,88 no cenário A e 0,98 no B.
- O cenário A é mais difícil. Depois do scan, o contexto deixa a própria máquina "marcada" por 5 min. A maior parte dos 4,8 falsos alertas por hora vem daí.
- A v1 acha quase tudo, mas dá mais de 20 falsos alertas por hora. Ela alerta tanto que parte das detecções no cenário A pode ser coincidência.
- O Zeek sensível achou 86 de 110 e não deu falso alerta.

## 08

- Sim. O modelo detecta 9 de 10 rodadas sem nada do CIC no treino. O Zeek sensível acha 7, e o TRW por porta acha 5.
- A rodada perdida é a 4, com firewall. Ela tem só 39 conexões para 2 portas. A rodada 2 passou por pouco, com probabilidade 0,51.
- O F1 fica bem abaixo do lab: 0,70. O recall é bom (0,81). O que pesa é a precisão (0,62), porque há 117 janelas de scan contra 12 mil normais.
- Treinar também com a casa corta os falsos alertas pela metade, de 13,2 para 6,6 por hora. O modelo não perde nenhuma rodada com isso.
- O que ainda engana o modelo é HTTPS que falha e consulta ao controlador de domínio.
- Limites: são só 10 rodadas, e fui eu que separei as rodadas pelas pausas do atacante. Nesta captura o atacante não mandou FIN, Xmas nem Null, então esses tipos ficam sem teste aqui.

## 09

- O melhor modelo (v2, lab + casa) marca 0,34% das janelas. Isso dá 5,9 falsos alertas por hora, perto dos 6,6 da sexta.
- Só com o lab, a v2 dá 39,6 por hora. A maior parte vem de servidores da internet encerrando conexões antigas, que o extrator de fluxos corta ao meio. Contando só as máquinas internas, são 9,4.
- O que sobra vem principalmente de HTTPS que falha.
- O Zeek sensível dá 0,4 por hora, bem menos. Em troca, perde mais scans (notebooks 08 e 10).
- Para uso real, 6 por hora ainda é muito.

## 10

- O melhor modelo (v2, lab + casa) acha de 106 a 110 dos 110 scans, em 4 a 6 s, com 6 a 10 falsos alertas por hora.
- As 4 perdas na segunda são 2 `-sU` e 2 `-sV`. São os tipos com menos sondas, o mesmo ponto fraco que apareceu na casa.
- O Zeek sensível perde os mesmos 25 scans nos dois dias: todos os `-sU`, `-sF` e `-sX` e um scan lento em Python.
- A janela de 60 s erra um pouco menos no tráfego normal. Em troca, perde mais scans e demora cerca de 30 s.
