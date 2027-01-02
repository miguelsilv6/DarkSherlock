# Protocolo da avaliação (dezembro de 2026)

Fixado **antes** da recolha. Substitui por inteiro a avaliação de outubro de 2026: nenhum
dado dessa avaliação é reutilizado. Qualquer desvio é registado em «Desvios», com data e
motivo, e relatado no Capítulo 6.

## 1. Versão e ambiente

- DarkSherlock `v0.70`, pipeline 2.4 (*commit* `c93f58e`). Código e dependências não mudam
  durante a recolha.
- Contentor LXC Debian num servidor Proxmox partilhado, sem GPU. CPU, RAM, dependências,
  hashes dos modelos e motores ativos ficam registados antes da primeira execução.
- Modelo principal: Phi-3.5-mini (GGUF, Q4_K_M), executado na própria aplicação.

## 2. Cenários

Oito, os dois primeiros de cada domínio por ordem numérica, sem olhar a resultados:
A1, A2, B1, B2, C1, C2, D1, D2.

- A1, A2, B1, B2, C2, D1 e D2: casos públicos de `scenarios.public.json`.
- C1: email sintético num domínio reservado (`.test`). É um controlo negativo: o resultado
  correto é zero fontes.
- A3 serve só de piloto e não entra em nenhum resultado.
- `scenarios.public.json` traz o C1 por preencher, para o email do investigador. Este protocolo
  **não o usa**: em `scenarios.local.json`, o C1 leva a *query* sintética abaixo. O piloto não
  começa sem confirmar que o ficheiro local tem exatamente estas *queries*.

| Cenário | *Query* |
|---|---|
| A1 | `LockBit leak site` |
| A2 | `RockYou2024 password leak` |
| B1 | `Akira ransomware` |
| B2 | `Ragnar Locker TAP Air Portugal` |
| C1 | `john.doe@example-corp.test breach` |
| C2 | `LinkedIn scraped data 700 million` |
| D1 | `Twitch source code leak` |
| D2 | `Toyota T-Connect access key leak` |

## 3. Quem faz o quê

O autor executa o baseline manual e rotula as fontes. **Não há segundo revisor das
fontes.** Por isso:

- não se calcula concordância entre revisores;
- a EQ-04 (qualidade dos relatórios) é avaliada por **uma pessoa externa**, porque o autor
  escreve os relatórios manuais e não os pode avaliar às cegas (secção 5.1);
- as EQ-02 e EQ-03 são descritivas, sem teste de hipóteses.

O autor desenvolveu a ferramenta e já conhecia estes casos: é uma ameaça à validade, a
declarar.

## 4. Recolha

Ordem fixa: A1, B1, C1, D1, A2, B2, C2, D2. Se o tempo acabar, fica pelo menos um cenário
por domínio.

Para cada cenário:

1. As três execuções do DarkSherlock são lançadas quando começa o baseline manual do mesmo
   cenário, em máquinas diferentes.
2. O baseline segue as cinco etapas, ferramentas e regras de `baseline_manual/README.md`
   (Ahmia, Tor66 e The Deep Searches; até 20 fontes; sem LLM), uma vez por cenário, medido
   com `baseline_helper.py`.
3. O autor **não abre os resultados do DarkSherlock** antes de acabar todos os baselines.
4. Interrupções durante uma etapa são anotadas. Não se corrigem tempos à mão.
5. Uma execução falhada repete-se uma vez; as duas ficam registadas.

### Regras precisadas depois do piloto (28/12/2026, antes do primeiro cenário)

O piloto (A3) mostrou pontos por definir. Valem por igual nos oito cenários:

- **Pesquisa (etapa 2):** a mesma pesquisa é lançada nos três motores em paralelo. O cronómetro
  arranca antes da primeira e para quando a última página carrega. Só conta a primeira página
  de cada motor, até 20 resultados.
- **Página que não abre:** espera de um minuto, uma nova tentativa e segue-se em frente.
- **Lista de fontes para as EQ-02/03:** preenchida entre as etapas 3 e 4, **com o cronómetro
  parado**, porque serve a avaliação e não a investigação. É extraída das páginas de resultados
  guardadas; o autor só indica quais escolheu.
- **Endereço de uma fonte:** o que consta da página de resultados, mesmo que o site reencaminhe.
- **Leitura:** a leitura atenta das fontes é feita com o cronómetro a contar (etapa 4 ou 5).
- **Recursos:** contentor com 8 núcleos e 8 GB de RAM, sem alterações até ao fim da recolha.

### Regras precisadas depois do A1 (28/12/2026, antes do B1)

Valem do B1 ao D2. O A1 não se repete nem se corrige:

- **Texto a recolher (etapa 4):** todo o texto da página aberta (selecionar tudo e copiar), e não
  só o título ou um excerto. «Texto relevante», no README, deixava a quantidade ao critério do
  autor. Não se copiam dados pessoais de vítimas; a omissão é assinalada com `[omitido]`.
- **Anúncios:** os resultados identificados como anúncio pelo motor não se escolhem.
- **Endereço citado na descrição de um resultado:** não é uma fonte; conta o do resultado.
- **Fecho da etapa 4:** o cronómetro para quando o último ficheiro fica guardado. O envio para a
  máquina e os hashes fazem-se a seguir, fora do tempo.

### Regras precisadas depois do B1 (28/12/2026, antes do C1)

Valem nos seis cenários seguintes:

- **Cenário completo:** cinco etapas cronometradas, três execuções automáticas concluídas e um
  relatório manual com as secções 2 a 5 preenchidas e excerto e relevância em cada fonte. Só os
  cenários completos entram na EQ-01 e na EQ-04.
- **Guião:** as etapas são conduzidas por `baseline_manual/cenario.sh`, que só para a etapa 5
  quando o ficheiro guardado está completo, ou regista o cenário como incompleto. Verifica o
  preenchimento, não a qualidade.
- **Modelo do relatório:** URL, hash e hora de cada fonte são preenchidos pelo guião com o
  cronómetro parado. Reduz o tempo manual, ou seja, não favorece o DarkSherlock.
- **Motores:** usam-se os endereços .onion de `search.py`, no Tor Browser em *Safest*.

Resultado do piloto, que não entra na análise: baseline manual 1719,5 s; DarkSherlock 1010,7 s
(uma execução, na noite anterior).

A sensibilidade aos cinco modelos e as EQ-05 a EQ-07 correm à parte, com os mesmos oito
cenários, fora das horas do baseline.

## 5. Fonte relevante

Página acessível cujo **conteúdo** trata da entidade ou do incidente da query e traz pelo
menos uma informação útil à investigação: vítima, data, endereço, indicador técnico, amostra,
oferta ou contacto. Não são relevantes: páginas que só repetem os termos, listas de ligações,
burlas sem relação com o caso e páginas dos próprios motores. As que não abrem são
«inacessíveis».

As folhas não mostram que condição encontrou cada fonte. Pelo menos 24 horas depois, o autor
volta a rotular 20 % das fontes, sorteadas, sem ver os primeiros rótulos. Reporta-se a
concordância consigo próprio, que **não substitui** a de dois revisores.

### 5.1. Qualidade dos relatórios (EQ-04)

- **Avaliador:** uma pessoa com experiência na área, que não participou no DarkSherlock e
  aceitou a 28/12/2026, antes do primeiro cenário emparelhado. O perfil e a relação com o autor
  são declarados na tese.
- **Relatórios:** por cenário, o manual e o da **primeira** das três execuções do modelo
  principal, sem escolha posterior.
- **Sem evidência:** se essa execução não tiver evidência, o cenário sai da EQ-04 nas duas
  condições, e a exclusão é relatada.
- **Às cegas:** ordem aleatória, sem origem, metadados nem hashes (`eq04_review.py build`). O
  avaliador não sabe que se comparam duas condições, não vê tempos, não usa IA e não fala das
  notas com o autor antes de as entregar. Nas duas condições, as fontes citam-se como
  `[FONTE N]`. O estilo pode ainda denunciar a origem: a cegueira é parcial.
- **Rubrica (1 a 5):** correção técnica, auditabilidade, utilidade operacional e ausência de
  *hallucinations*. Contam-se também as afirmações verificáveis e as que têm citação válida,
  contra o texto das fontes entregue com cada relatório.
- **Análise:** médias e diferenças por cenário. Sem teste de hipóteses e sem concordância,
  porque há um só avaliador.

## 6. Análise

| Questão | Medida | Tipo |
|---|---|---|
| EQ-01 | Tempo por cenário (média das 3 execuções contra o baseline) e *speedup* | Confirmatória: Wilcoxon emparelhado, unilateral, α = 0,05 |
| EQ-02 | *Recall* relativo ao *pool* | Descritiva |
| EQ-03 | P@20, R@20 e F1@20 | Descritiva |
| EQ-04 | Rubrica de 1 a 5 e taxa de citação correta | Exploratória, um avaliador |
| EQ-05 | Integridade dos hashes, determinismo e audit trail | Verificação direta |
| EQ-06 | Motores indisponíveis, recolha com sucesso e falha induzida | Descritiva |
| EQ-07 | Recusas por variante de prompt e modelo | Exploratória: McNemar |

- A unidade de análise é o cenário. Com menos de seis cenários completos, a EQ-01 passa a
  descritiva.
- Todos os cenários completos são reportados, sejam os resultados favoráveis ou não.
- O SHA-256 é calculado sobre o texto extraído, e não sobre o HTML original.

## 7. Dados

- Cópia diária, com hashes SHA-256, para fora do servidor.
- Nada de `evaluation/ensaio/` (dados simulados) entra na análise. Antes de analisar,
  confirma-se que nenhum ficheiro contém `ensaio-ficticio` nem datas de 2000-01-01.

## Desvios

- **28/12/2026, antes do A1:** a EQ-04 passa de «não avaliada» a exploratória, por haver um
  avaliador externo, possibilidade já prevista na versão inicial.
- **28/12/2026, antes do A1:** ao consultar o estado da bateria, o autor viu os tempos e o
  tamanho dos relatórios da EQ-07 para o Phi-3.5-mini em alguns cenários (entre eles A1, B2, C1 e
  C2), e portanto se havia ou não evidência. Não viu fontes nem conteúdo.
- **28/12/2026, A1:** na etapa 4 foram guardados textos muito curtos (10 fontes, 1843 bytes no
  total; cinco com menos de 70 bytes), na maioria títulos ou primeiras linhas. O tempo da etapa
  (190,6 s) pode por isso estar abaixo do que daria a recolha integral. A EQ-01 é apresentada com
  e sem o A1.
- **28/12/2026, A1:** o texto integral das mesmas páginas é guardado depois de fechado o cenário,
  sem cronómetro e em pasta à parte (`A1_integral`), só para o avaliador da EQ-04 poder verificar
  as afirmações. O relatório, os ficheiros originais e os tempos não mudam.
- **28/12/2026, A1:** o envio dos ficheiros e o hash global ficaram fora do tempo da etapa 4. A
  lista de fontes escolhidas foi corrigida antes dessa etapa, com o cronómetro parado: saiu um
  anúncio e um endereço reencaminhado foi trocado pelo do resultado.
- **28/12/2026, A1:** o relatório manual guardado é o modelo por preencher. O autor indica que o
  escreveu, mas o texto não foi encontrado até à data. Sem relatório, os 1250,0 s da etapa 5 não
  são tempo de redação verificável, e o A1 conta como incompleto.
- **28/12/2026, B1:** o relatório manual ficou incompleto (só a secção 3 tem texto), com 168,9 s na
  etapa 5. O B1 conta como incompleto.
- **28/12/2026, A1 e B1:** não se repetem, porque o autor já conhece as fontes. Os tempos são
  publicados, mas ficam fora da EQ-01 e da EQ-04. As listas de fontes mantêm-se nas EQ-02 e EQ-03.
  Esta regra substitui a apresentação da EQ-01 com e sem o A1. Restam seis cenários, o mínimo para
  o teste. A decisão foi tomada sem ver os resultados do DarkSherlock.
- **28/12/2026, B1:** as páginas de resultados do Ahmia e do Tor66 vieram dos sites `ahmia.fi` e
  `www.tor66.net`, e não dos .onion que a ferramenta usa.
- **02/01/2027, mais dois cenários:** juntam-se o B3 (`SmokeLoader malware`) e o D3 (`Lapsus$ Impresa
  leak`), casos públicos já definidos em `scenarios.public.json`, depois do D2. Ordem do que falta:
  C1, D1, A2, B2, C2, D2, B3, D3. Motivo: com o A1 e o B1 incompletos restavam seis cenários, o
  mínimo para o teste, sem margem para falhas. O C3 fica de fora porque prevê um NIF real. O
  domínio A fica só com o A2, e por isso não se tiram conclusões por domínio.
- **02/01/2027, análise:** acrescentam-se à secção 6 (1) o IC de 95 % da média geométrica do *speedup*,
  que passa a ser o resultado principal da EQ-01, ao lado do teste já previsto; (2) a EQ-01 com e sem
  o C1, que é um controlo negativo; (3) o *recall* do DarkSherlock só com os três motores do baseline.
  As EQ-02 a EQ-04 continuam sem teste de hipóteses.
- **02/01/2027, scripts:** os de análise passam a seguir este protocolo: cenários completos indicados
  à mão, um só revisor, e evidência da EQ-04 com o mesmo formato nas duas condições. A ferramenta
  avaliada não muda e continua a ser a do *commit* `c93f58e`.
