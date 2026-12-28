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
