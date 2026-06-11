# Real-Time Web Monitoring & Penetration Testing Application

[Português](#português) | [English](#english)

---

## Ethical Disclaimer & Usage Policy

As I prepare to distribute the executable version of this tool, a critical reminder on professional compliance: This suite is built exclusively for authorized diagnostics and local environments. Users must never launch stress tests or vulnerability scans against third-party public websites without explicit consent. Unauthorized probing will trigger modern WAF defenses, leading to immediate IP blacklisting (bans) and severe legal consequences. Test responsibly within your own sandbox.

---

## Licença / License
This project is licensed under the **GNU GPLv3**. See the [LICENSE](LICENSE) file for details.

---

## Português

Esta é uma aplicação web interativa desenvolvida em Python com **Streamlit**, concebida para a monitorização web em tempo real e testes de intrusão (*penetration testing*). A ferramenta fornece uma interface gráfica moderna para analisar vulnerabilidades, inspecionar tráfego e avaliar a postura de segurança de sistemas web.

### Funcionalidades, Arquitetura e Engenharia Central

#### UI/UX & Layout de Estado Inicial
Para proporcionar uma experiência limpa ao utilizador, o painel evita iniciar com um ecrã vazio. Inclui um **Modo de Estado Inicial** que renderiza um *wireframe* estruturado com 3 colunas simétricas (Estabilidade de Rede, SSL/TLS e Segurança) juntamente com um cartão informativo que indica "Awaiting Execution...". A interface faz uma transição fluida para as métricas em tempo real no milissegundo em que o loop em segundo plano é acionado.

#### Arquitetura & Engenharia do Sistema
A aplicação isola a telemetria em segundo plano das tarefas pesadas. A suite possui **36 módulos de auditoria independentes** com integração nativa do sistema operativo:

*   **Controlador Nativo de VPN para Linux:** Integrado diretamente com o NetworkManager através de chamadas de subprocesso via `nmcli`. A aplicação inicia ou desliga os túneis diretamente a partir da barra lateral. A telemetria intercetará automaticamente a alteração de rede, atualizando instantaneamente a exibição dupla de IP (IP Alvo vs IP Externo Mascarado) sem interromper as verificações em curso.
*   **Telemetria em Segundo Plano:** Monitorização contínua com latência de 5 segundos mapeada em gráficos de linhas reativos, com interruptores controlados pelo utilizador para verificação SSL (`verify=False`) e redirecionamentos HTTP.
*   **Camada AppSec (OWASP Top 10):** Motores de injeção automatizados para testar falhas de SQLi, XSS, LFI e XXE, além de uma interface de terminal interativa para Command Injection.
*   **Varredura Profunda de WordPress:** Módulos especializados para enumerar utilizadores via REST API, mapear plugins ativos e verificar logs de depuração expostos ou cópias de segurança vulneráveis.
*   **Inteligência de Infraestrutura & Rede:** Um scanner TCP/UDP de 30 portas, mapeador nativo de cache ARP do Linux (`ip neigh`), auditoria de anti-spoofing DNS (SPF/DMARC) e análise completa de WHOIS.

#### Testes & Resiliência da Infraestrutura
O scanner foi testado contra um ambiente de desenvolvimento local — um servidor Apache configurado com PHP que aloja um site local. Para avaliar a fadiga de recursos, foi implementado o módulo **Multithreaded HTTP Flood**, bombardeando o servidor local com 5.000 pedidos simultâneos. O servidor Apache/PHP processou com sucesso toda a vaga de tráfego com um tempo de resposta de pico máximo de apenas 79ms e uma taxa de perda de pacotes de 0%.

### Pré-requisitos (Ubuntu)
Antes de começar, certifique-se de que tem as dependências essenciais do sistema instaladas:
```bash
sudo apt update
sudo apt install python3-pip python3-venv python3-tk git network-manager-openvpn-gnome openvpn -y
```

### Configuração e Controlo da OpenVPN
A aplicação suporta a integração com redes privadas virtuais para os seus cenários de teste autorizados utilizando o módulo embutido detalhado na arquitetura.

1. **Configuração Inicial:** Importe o ficheiro `.ovpn` da sua rede de testes nas definições de rede do Ubuntu ou coloque-o na pasta do projeto.
2. **Controlo via Interface (GUI):** O utilizador pode **controlar, ativar, desativar e monitorizar em tempo real** o estado da sua ligação OpenVPN através do painel lateral.

###  1. Configurar o Ambiente Virtual (venv)
Siga estes passos para clonar o repositório, criar o ambiente isolado e instalar todas as dependências do projeto:

```bash
# Criar o ambiente virtual
python3 -m venv venv

# Ativar o ambiente virtual
source venv/bin/activate

# Atualizar o gerenciador de pacotes e instalar os requisitos
pip install --upgrade pip
pip install -r requirements.txt
```

###  2. Executar a Aplicação em Desenvolvimento
Com o ambiente virtual (`venv`) ativo, pode iniciar a aplicação de duas formas:

**Via Streamlit direto:**
```bash
streamlit run app.py
```

**Via Script Wrapper (utilizado pelo executável):**
```bash
python run_app.py
```
A aplicação abrirá automaticamente no seu navegador predefinido (geralmente em `http://localhost:8501`).

###  3. Como Gerar o Executável (Ubuntu)
Para compilar a aplicação Streamlit num único executável nativo do Linux utilizando o PyInstaller, execute:

```bash
# Limpar caches de compilações anteriores
rm -rf build dist

# Compilar utilizando as configurações do ficheiro .spec
pyinstaller --clean app.spec
```
O binário final será gerado na pasta **`dist/`**. Para iniciar a aplicação compilada, execute no terminal:
```bash
./dist/app
```

---

## English

This is an interactive web application built with **Streamlit** in Python, designed for real-time web monitoring and penetration testing. The tool provides a modern graphical dashboard to analyze vulnerabilities, inspect traffic, and evaluate the security posture of web systems.

###  Features, Architecture & Core Engineering

#### UI/UX & Initial State Layout
To deliver a clean user experience, the dashboard avoids starting as a blank screen. It features an **Initial State Mode** that renders a structured wireframe with 3 symmetrical columns (Network Stability, SSL/TLS, and Security) alongside an info card stating "Awaiting Execution...". It transitions seamlessly into live metrics the millisecond the background loop is triggered.

#### Architecture & Core Engineering
The app isolates background telemetry from heavy tasks. The suite features **36 independent auditing modules** with native OS integration:

*   **Native Linux VPN Controller:** Integrated directly with NetworkManager via `nmcli` subprocess calls. The app spins up/tears down tunnels from the sidebar. Telemetry automatically intercepts the network shift, instantly updating the live dual-IP display (Target IP vs Masked External IP) without stopping ongoing scans.
*   **Background Telemetry:** Continuous 5-second latency tracking mapped onto reactive line charts, with user-controlled switches for SSL verification (`verify=False`) and HTTP redirects.
*   **AppSec Layer (OWASP Top 10):** Automated injection engines to test for SQLi, XSS, LFI, and XXE flaws, plus an interactive Command Injection terminal interface.
*   **WordPress Deep Scan:** Specialized modules to enumerate users via REST API, map active plugins, and check for exposed debug logs or loose backups.
*   **Network & Infra Intel:** A 30-port TCP/UDP scanner, native Linux ARP cache mapper (`ip neigh`), DNS anti-spoofing audit (SPF/DMARC), and full WHOIS parsing.

#### Testing & Infrastructure Resilience
The scanner was put to the test against a local development stack — a finely tuned Apache server running PHP hosting a local site. To assess resource fatigue, the suite’s **Multithreaded HTTP Flood** module was deployed, bombarding the local server with 5,000 simultaneous requests. The results were outstanding: the Apache/PHP stack successfully processed the entire wave of traffic with a maximum peak response time of just 79ms and a 0% packet loss rate.

###  Prerequisites (Ubuntu)
Before starting, ensure you have the essential system dependencies installed:
```bash
sudo apt update
sudo apt install python3-pip python3-venv python3-tk git network-manager-openvpn-gnome openvpn -y
```

###  OpenVPN Configuration & Control
The application supports virtual private network integration for your authorized testing scenarios using the built-in controller module.

1. **Initial Setup:** Import your test network's `.ovpn` file into Ubuntu's network settings or place it within the project directory.
2. **Control via Interface (GUI):** The user can **control, activate, deactivate, and track in real time** the OpenVPN connection status directly through the side panel.

###  1. Setting Up the Virtual Environment (venv)
Follow these steps to clone the repository, create an isolated environment, and install all required project dependencies:

```bash
# Create the virtual environment
python3 -m venv venv

# Activate the virtual environment
source venv/bin/activate

# Upgrade pip and install requirements
pip install --upgrade pip
pip install -r requirements.txt
```

###  2. Running the Application in Development
With the virtual environment (`venv`) active, you can start the application in two ways:

**Via direct Streamlit command:**
```bash
streamlit run app.py
```

**Via Wrapper Script (used by the executable):**
```bash
python run_app.py
```
