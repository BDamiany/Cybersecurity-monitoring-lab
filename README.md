# Laboratório SOC: SIEM com Wazuh

Laboratório prático de Blue Team/SOC construído do zero em máquina virtual, para praticar monitoramento, análise de logs e detecção de ameaças com um SIEM open source.

**Status:** em andamento (instalação, agente e primeira regra customizada concluídos em 31/12/2026; demais cenários pendentes).

---

## 1. Problema que o laboratório resolve

Vagas de analista SOC N1 pedem experiência prática com SIEM, logs, Windows/Linux, MITRE ATT&CK e criação/validação de detecções. O objetivo é montar um ambiente próprio, gerar eventos reais e investigar os alertas, em vez de apenas estudar teoria.

## 2. Topologia / arquitetura

Fase 1 (atual): servidor Wazuh *all-in-one* monitorando a si mesmo.

```
 Windows 11 (host, Acer Aspire, 8 GB RAM)
 └── VirtualBox
      └── VM "Wazu-Server" - Ubuntu Server 24.04.5 LTS
           ├── Wazuh indexer
           ├── Wazuh manager (+ agente local)
           └── Wazuh dashboard (HTTPS 443)

 Acesso ao painel: navegador do host -> https://localhost:8443
 (redirecionamento de porta NAT: 8443 -> 443; 2222 -> 22 para SSH)
```

| Item | Valor |
|---|---|
| Hipervisor | VirtualBox |
| SO da VM | Ubuntu Server 24.04.5 LTS |
| Recursos da VM | 2 vCPU, 4 GB RAM (+4 GB swap), 50 GB de disco dinâmico |
| Rede | NAT (adaptador 1) com redirecionamento de portas |
| Versão do Wazuh | 5.0.0 |

## 3. Tecnologias utilizadas

VirtualBox, Ubuntu Server, Wazuh (indexer, manager, dashboard), SSH, MITRE ATT&CK (mapeamento dos alertas).

## 4. Procedimento de implementação

1. Criação da VM no VirtualBox com a ISO do Ubuntu Server 24.04.5.
2. Instalação do SO, criação de swap de 4 GB (`/swapfile`, persistido em `/etc/fstab`) para compensar a RAM limitada.
3. Snapshot antes da instalação do Wazuh (`antes-do-wazuh`).
4. Instalação do Wazuh com o assistente oficial (modo all-in-one):

```bash
curl -sO https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-install-5.0.0.sh
sudo bash ./wazuh-install-5.0.0.sh -a -id
```

5. Acesso ao dashboard por redirecionamento de porta (host 8443 -> VM 443).
6. Instalação do `openssh-server` na VM (não vinha por padrão) e configuração de redirecionamento de porta adicional (host 2222 -> VM 22), para acesso via SSH a partir do Windows (facilita copiar/colar comandos).
7. Registro do agente Wazuh na própria VM (monitorando a si mesma), via token de enrollment gerado no manager:
   ```bash
   sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address 10.0.2.15
   ```
8. Instalação do pacote do agente com o token, ativação do serviço (`systemctl enable --now wazuh-agent`) e confirmação do status **Active** no painel (Endpoints).

## 5. Cenários de teste e evidências

> Cada cenário terá prints em `evidencias/` e a técnica MITRE ATT&CK correspondente.

| # | Cenário | Técnica ATT&CK esperada | Status |
|---|---|---|---|
| 1 | Login no dashboard e exploração dos eventos | - | concluído |
| 2 | Força bruta no SSH (múltiplas tentativas de login falho) | T1110 (Brute Force) | concluído |
| 3 | Monitoramento de integridade de arquivos (FIM) em `/etc` | T1098 / T1565 | pendente |
| 4 | Detecção de vulnerabilidades dos pacotes instalados | - | pendente |
| 5 | Regra customizada de detecção + validação | T1110 (Brute Force) | concluído |

### Detalhe do cenário 2 — Força bruta no SSH

Gerada com múltiplas tentativas de login SSH com senha incorreta contra o próprio servidor (`ssh vboxuser@10.0.2.15`, via redirecionamento de porta). O Wazuh classificou corretamente cada tentativa:

- **Regra padrão disparada:** `Failed authentication attempt - vboxuser` (nível *low*, 17 a 55 ocorrências conforme o teste).
- **Técnica ATT&CK mapeada automaticamente:** T1110 (Brute Force) / tática Credential Access (TA0006).
- **Evento de origem:** `rhost=10.0.2.2` — esse é o gateway virtual do NAT do VirtualBox, não o IP real de quem gerou o tráfego. É uma particularidade de laboratórios com rede NAT: em um ambiente real, o `srcip` seria o IP verdadeiro do atacante.
- **Achado:** mesmo com dezenas de falhas em poucos minutos, o nível do alerta não escalou sozinho para "high/critical". Isso levou ao cenário 5.

### Detalhe do cenário 5 — Regra customizada de detecção

**Contexto:** o Wazuh 5.0.0 trocou o formato clássico de regras (XML, com `frequency`/`timeframe`) por regras no formato **Sigma** (YAML). Na pesquisa feita, não foi encontrado suporte documentado, nessa versão, para threshold nativo (N eventos em M segundos) dentro de uma única regra Sigma — o recurso de "correlation" do Wazuh 5.0 serve para ligar *achados de regras diferentes* dentro de uma janela de tempo (`correlation_time_window`), não para contar repetições da mesma regra. Esse é um achado documentado do laboratório, não uma limitação da minha regra.

**Solução adotada:** criação de uma regra Sigma customizada que eleva a severidade de falhas de SSH especificamente quando a origem está dentro da faixa de rede do laboratório (`source.ip|cidr: 10.0.2.0/24`), demonstrando o ciclo completo de criação e validação de detecções suportado pela plataforma.

1. **Integração customizada** criada (`ssh-lab-custom`), necessária porque uma regra só pode referenciar uma integração do próprio espaço de trabalho (Draft/Custom), e a integração `system-auth` usada pelos eventos de SSH é do conteúdo padrão (Standard, somente leitura).
2. **Regra criada** (`Falha de SSH repetida - rede do laboratorio`), nível `high`, mapeada em T1110/TA0006:
   ```yaml
   id: 00000000-0000-0000-0000-000000000000
   status: experimental
   level: high
   logsource:
     product: ssh-lab-custom
     category: authentication
   detection:
     selection:
       event.action: authentication-failure
       source.ip|cidr: 10.0.2.0/24
     condition: selection
   tags:
     - attack.credential-access
     - attack.t1110
   mitre:
     technique:
       id: [T1110]
       name: [Brute Force]
     tactic:
       id: [TA0006]
       name: [Credential Access]
   metadata:
     title: "Falha de SSH repetida - rede do laboratorio"
     author: "Brenno Damiany"
     description: "Eleva a severidade de falhas de autenticacao SSH originadas da rede interna do laboratorio (NAT), para fins de teste de deteccao."
   ```
3. **Validação com Log Test** (espaço Test): a regra bateu contra a linha de log real capturada no cenário 2 (`1 rule evaluated, 1 matched`, nível High).
4. **Promoção para produção** (espaço Custom) e criação de um detector (`ssh-lab-detector`, rodando a cada 2 minutos sobre o índice `wazuh-events-v5-system-activity`).
5. **Validação em produção:** repetição do teste de força bruta gerou **3 findings reais de nível High** com a regra customizada, confirmados no dashboard.

## 6. Resultados obtidos

- Instalação do Wazuh 5.0.0 (indexer, manager e dashboard) concluída com sucesso após correção de erros (ver seção 7).
- Dashboard acessível pelo navegador do host.
- Agente registrado e ativo, monitorando o próprio servidor.
- Ataque de força bruta simulado via SSH, detectado e corretamente mapeado para T1110 (Brute Force) pela regra padrão do Wazuh, mesmo sem escalar a severidade.
- Regra de detecção customizada criada, testada (Log Test) e validada em produção, gerando 3 findings reais de nível **High** com a técnica correta mapeada.
- Demais resultados serão registrados após os cenários restantes da seção 5.

## 7. Erros, limitações e recomendações

### Erros encontrados e correções

| Problema | Causa | Solução |
|---|---|---|
| A VM instalou o SO sozinha, sem o fluxo esperado | Instalação não assistida do VirtualBox ficou ativada | Desmarcar a instalação não assistida ao criar a VM |
| Tela preta e travamentos (soft lockups) durante a instalação | Atualizações de segurança rodando em VM com poucos recursos | Aguardar, desligar a VM à força e reiniciar; o sistema concluiu a configuração no boot seguinte |
| Falha de login após a instalação | Credenciais assumidas incorretamente | Redefinição da senha pelo modo de recuperação do GRUB (`mount -o remount,rw /` e `passwd <usuário>`) |
| Primeira instalação do Wazuh falhou no indexer: `dpkg was interrupted` | Instalação de pacotes anterior interrompida (systemd em versões 8.17 vs 8.18) | `sudo apt-get update`, `sudo apt-get -f install -y`, `sudo dpkg --configure -a` e reinício |
| Script do assistente impresso na tela e erro `./: Is a directory` | `curl -s` sem a opção `-O` (letra O maiúscula) | Usar `curl -sO <url>` |
| Aviso de requisitos mínimos de hardware | VM com 4 GB RAM/2 vCPU; o recomendado é 8 GB/4 vCPU | A instalação seguiu apenas com o aviso; adicionado swap |
| Dashboard inacessível pelo host | Rede NAT não expõe a porta 443 | Redirecionamento de portas no VirtualBox |
| SSH do host para a VM não conectava (`Connection aborted`) | Pacote `openssh-server` não vinha instalado por padrão | `sudo apt-get install -y openssh-server` e `systemctl enable --now ssh` |
| Painel não mostrava eventos recentes | Filtro de intervalo de tempo do dashboard estava fixo em uma janela passada | Ajustar o seletor de tempo (ex. "Last 1 hour") e atualizar |
| Erro "cannot create rules in the standard space" | Seletor de espaço do Ruleset management estava em **Standard** (somente leitura) | Trocar para o espaço **Draft** antes de criar regras |
| Erro de validação "fields belong under metadata: title" | Campo `title` duplicado no topo do YAML e dentro de `metadata` | Remover o `title` do nível raiz, manter só em `metadata.title` |
| Erro "tem que fazer uma integration pra criar" ao criar a regra | `logsource.product` apontava para `system-auth`, que é conteúdo padrão (Standard), não pode ser referenciado por uma regra no espaço Draft/Custom | Criar uma integração customizada própria (`ssh-lab-custom`) e usá-la no `logsource.product` |

### Limitações

- Host com 8 GB de RAM: não é possível rodar o servidor Wazuh e uma VM Windows ao mesmo tempo.
- O desempenho do dashboard na primeira carga é lento por causa da pouca memória.
- Ambiente de laboratório: certificado autoassinado e acesso apenas local.
- O Wazuh 5.0.0 não oferece, de forma documentada, threshold nativo (N eventos em M segundos) dentro de uma regra Sigma individual — diferente do antigo `frequency`/`timeframe` das regras XML do Wazuh 4.x. O recurso de correlação do 5.0 liga achados de regras diferentes, não conta repetições da mesma regra.
- Em laboratório com rede NAT, o `srcip` registrado é o gateway virtual do VirtualBox (`10.0.2.2`), não o IP real da origem.

### Recomendações

- Alocar o máximo de RAM possível ao servidor Wazuh e usar snapshots antes de cada etapa.
- Para a fase 2 (Windows com Sysmon e Atomic Red Team), ampliar a RAM do host ou hospedar o servidor em nuvem.
- Trocar a senha padrão do `admin` e criar um usuário nominal para uso diário.
- Para detecção por volume/frequência no Wazuh 5.0, considerar regras baseadas em condição de campo (como a de CIDR usada aqui) em vez de threshold, até que o suporte a contagem nativa em Sigma seja confirmado em versões futuras.

## 8. Próximos passos

- [x] Registrar o agente e validar o status *Active*
- [x] Executar o cenário 2 (força bruta SSH) e criar/validar uma regra customizada (cenário 5)
- [ ] Executar os cenários 3 e 4 (FIM e vulnerabilidades) e anexar evidências
- [ ] Anexar prints em `evidencias/` para todos os cenários concluídos
- [ ] Fase 2: endpoint Windows com Sysmon + Atomic Red Team
