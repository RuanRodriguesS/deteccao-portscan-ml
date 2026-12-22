# Detecção de port scan com machine learning

Projeto de iniciação científica. Montei um laboratório com três máquinas virtuais para gerar tráfego normal e
port scans. Os pacotes capturados viram janelas de comportamento por IP de origem. Um Random Forest decide se
cada janela é scan. Testei o detector no lab, na rede da minha casa e no dataset público CIC-IDS2017.

## Resultados

| Teste | Scans detectados | Falsos alertas por hora | Notebook |
|---|---|---|---|
| Lab, 6 sessões em rodízio | 110 de 110 | 0,3 | 04 |
| Mesmo teste com o Zeek (limiar sensível) | 82 de 110 | 0 | 04 |
| Rede de casa, 5 scans de verdade do meu PC | 5 de 5 | 0 a 1,7 | 05 |
| CIC-IDS2017 sexta, scans de outra equipe | 9 de 10 rodadas | 6,6 | 08 |
| CIC-IDS2017 segunda, dia sem ataque | sem scan | 5,9 | 09 |

O CIC é o teste mais honesto, porque nada dele entra no treino. Ali o modelo acha quase todos os scans, mas o
F1 por janela cai para 0,70. O ponto fraco é o falso alerta numa rede corporativa, com muita conexão HTTPS e
LDAP falhando. O resumo de todos os testes está em `notebooks/avaliacao/00_resumo.ipynb`.

## Como o lab funciona

Três VMs no VirtualBox, ligadas por uma rede interna isolada (`10.10.10.0/24`):

| VM | Papel |
|---|---|
| SENSOR | alvo dos scans e do tráfego normal (nginx, dnsmasq, sshd, iperf3). Captura tudo com tcpdump |
| GEN | gera tráfego normal com vários perfis: web, DNS, SSH, backup, um cliente "barulhento", monitoramento |
| Kali | roda os scans (10 tipos do nmap, depois scans lentos, horizontais e com outras ferramentas) |

Cada sessão tem uma fase só de tráfego normal, uma fase com scans e outra só de normal. A Kali grava marcadores
no próprio pcap no começo e no fim de cada scan. Com isso, o rótulo de cada fluxo sai dos horários exatos.

Depois da captura, o pipeline roda no PC:

1. junta os pcaps com `mergecap` e extrai os fluxos com o NFStream;
2. rotula cada fluxo como scan ou normal pelos logs de ações;
3. agrupa os fluxos em janelas de 10 s e 60 s por IP de origem e calcula as features de comportamento;
4. soma 7 features de contexto, que olham os últimos 5 minutos do mesmo IP;
5. treina e avalia, sempre separando treino e teste por sessão.

O modelo não recebe IP, porta, horário, TTL nem opções TCP. Também tirei as features de tamanho de pacote,
porque elas entregavam a impressão digital do nmap.

## Pastas

| Pasta | O que tem |
|---|---|
| `notebooks/avaliacao/` | um notebook por combinação de treino e teste. Comece pelo `00_resumo` |
| `notebooks/analises/` | análises exploratórias, na ordem em que o projeto andou |
| `scripts/lab/` | o que roda nas VMs e na coleta: geradores, scans, checagens |
| `scripts/ml/` | o que roda no PC: dados, treino, detecção e medição |
| `scripts/legacy/` | versões antigas, só para histórico |
| `tools/zeek/` | scripts do Zeek usados na comparação (sem os binários) |
| `dataset/` | fluxos, janelas e contexto das 6 sessões do lab, e os resultados de cada notebook |

## Notebooks de avaliação

| Nº | Treino | Teste |
|---|---|---|
| 00 | resumo de todos | |
| 01 | lab a, b, d (2 de 3) | lab a, b, d (a que sobra) |
| 02 | lab a, b, d | lab difícil |
| 03 | lab a, b, d + difíceis | lab inédita |
| 04 | lab, 5 de 6 sessões | a sessão que sobra, contra Zeek e TRW |
| 05 | lab | rede de casa |
| 06 | lab + casa | rede de casa, em outros momentos |
| 07 | lab | scans do lab misturados no tráfego da casa |
| 08 | lab + casa | CIC-IDS2017, sexta (scans reais do CIC) |
| 09 | lab + casa | CIC-IDS2017, segunda (só normal) |
| 10 | lab + casa | scans do lab misturados no tráfego do CIC |

Os notebooks 08, 09 e 10 também mostram o treino só com o lab, para comparar.

Os notebooks são gerados pelo `gerar.py`. O conteúdo fica em `gerar.py`, `comum.py` e `leituras.md`. Se você
editar o `.ipynb` direto, a próxima geração sobrescreve a mudança.

```bash
python notebooks/avaliacao/gerar.py            # todos
python notebooks/avaliacao/gerar.py 01 02 00   # só alguns
```

## Scripts, na ordem em que rodam

**1. Gerar e capturar (`scripts/lab/`)**

| Script | Papel |
|---|---|
| `gen_v4.py`, `gen_v5.py`, `gen_v6.py` (e `gen_start_*.sh`) | tráfego normal das sessões a/b/d, difíceis e inédita |
| `alt_server.py` | serve páginas em portas fora do padrão |
| `atk_portscan_v2.sh`, `atk_portscan_v3.sh` | scans clássicos e difíceis, com marcadores no pcap |
| `mix_scan.sh`, `mix_scan_v2.sh` | scans a partir de um host que também faz tráfego normal |
| `clock_offset.sh`, `r8.sh`, `r8_dificil.sh` | relógio das VMs e acompanhamento da sessão |
| `post_collect_checks.py` | checagens da captura depois da coleta |

**2. Montar os dados (`scripts/ml/`)**

| Script | Papel |
|---|---|
| `build_dataset.py` | pcap → fluxos (NFStream) → rótulos → janelas de 10 e 60 s |
| `context_features.py` | 7 features dos últimos 5 minutos de cada IP |
| `features_v2.py` | versão v2 das features e treino do modelo v2 |
| `real_windows.py` | captura da casa → janelas |
| `cic_windows.py` | CIC → janelas rotuladas |
| `crosscheck_packets.py` | recalcula as features direto dos pacotes, para conferir o NFStream |

**3. Treinar e detectar (`scripts/ml/`)**

| Script | Papel |
|---|---|
| `train_final.py` | modelo v1, só com o lab |
| `train_real.py` | modelos com lab + casa |
| `detect.py` | roda o detector em pcaps novos |

**4. Medir (`scripts/ml/`)**

| Script | Papel |
|---|---|
| `train_eval.py` | primeira avaliação por rodízio |
| `baselines.py` | Zeek e TRW nos mesmos pacotes |
| `inject_eval.py`, `inject_f1.py` | scans do lab misturados em tráfego de fundo |
| `cic_eval.py` | todos os detectores num dia do CIC |

## Dados

- **Lab:** os dados processados das 6 sessões estão em `dataset/`. Com eles, os notebooks 01 a 03 rodam do zero.
  O 04 também precisa dos logs do Zeek, que saem de `scripts/ml/baselines.py`. Os pcaps brutos e os logs do Zeek
  não estão no repositório por causa do tamanho.
- **Rede de casa:** as capturas são privadas e não estão aqui. Os notebooks 05 a 10 e a análise de baselines já
  vêm executados e mostram só números agregados.
- **CIC-IDS2017:** baixe em https://www.unb.ca/cic/datasets/ids-2017.html. Usei os PCAPs de segunda
  (`Monday-WorkingHours.pcap`) e de sexta (`Friday-WorkingHours.pcap`).
- **Modelos treinados:** não estão aqui. Os scripts `train_final.py` e `train_real.py` geram de novo.

## Ambiente

Python 3.11 com nfstream 6.6, pandas, scikit-learn, xgboost, matplotlib, jinja2 e nbclient. A comparação usa o
Zeek 9.0.2 com os scripts de `tools/zeek/`.

```bash
conda create -n ids -c conda-forge python=3.11 pandas scikit-learn xgboost matplotlib jinja2 nbclient ipykernel pyarrow
conda activate ids
pip install nfstream==6.6.0
```

Os scans só rodaram dentro da rede isolada do lab e contra aparelhos meus.
