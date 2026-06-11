import json
import os
import socket
import ssl
import time
from datetime import datetime
from urllib.parse import urlparse
import pandas as pd
import requests
import streamlit as st

# ==========================================
# 1. CONFIGURAÇÃO DA PÁGINA E ESTADO
# ==========================================
st.set_page_config(
    page_title="Monitor Web Avançado", page_icon="🛡️", layout="wide"
)
st.title("🛡️ Sistema de Monitorização com Alertas Críticos")

if "executando" not in st.session_state:
    st.session_state.executando = False
if "ultimo_url" not in st.session_state:
    st.session_state.ultimo_url = ""
if "primeira_execucao" not in st.session_state:
    st.session_state.primeira_execucao = True

FICHEIRO_DADOS = "historico_analise.json"


# ==========================================
# 2. FUNÇÕES DE SUPORTE (MÓDULOS DE SEGURANÇA)
# ==========================================
def limpar_historico():
    if os.path.exists(FICHEIRO_DADOS):
        os.remove(FICHEIRO_DADOS)
    st.session_state.executando = False
    st.session_state.primeira_execucao = True


def extrair_dados_ssl(url):
    try:
        hostname = urlparse(url).netloc
        if not hostname:
            hostname = urlparse("https://" + url).netloc

        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=4) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                formato_data_ssl = r"%b %d %H:%M:%S %Y %Z"
                data_expiracao = datetime.strptime(
                    cert["notAfter"], formato_data_ssl
                )
                dias_restantes = (data_expiracao - datetime.now()).days

                emissor = "Desconhecido"
                for item in cert.get("issuer", []):
                    for sub_item in item:
                        if sub_item[0] == "organizationName":
                            emissor = sub_item[1]
                            break

                return {
                    "valido": True,
                    "emissor": emissor,
                    "expira_em": data_expiracao.strftime("%Y-%m-%d"),
                    "dias_restantes": dias_restantes,
                    "erro": None,
                }
    except Exception as e:
        return {
            "valido": False,
            "emissor": "Nenhum",
            "expira_em": "N/A",
            "dias_restantes": 0,
            "erro": str(e),
        }


def verificar_portas_abertas(url):
    hostname = urlparse(url).netloc
    if not hostname:
        hostname = urlparse("https://" + url).netloc

    portas_comuns = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        69: "TFTP",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        465: "SMTPS",
        993: "IMAPS",
        995: "POP3S",
        3128: "Squid Proxy",
        8080: "HTTP-Alt / Tomcat",
        8443: "HTTPS-Alt / Plesk",
        1433: "MSSQL",
        1521: "Oracle DB",
        3306: "MySQL / MariaDB",
        5432: "PostgreSQL",
        6379: "Redis",
        27017: "MongoDB",
        137: "NetBIOS",
        139: "NetBIOS",
        445: "SMB (Windows)",
        2049: "NFS (Linux)",
        3389: "RDP (Ambiente de Trabalho Windows)",
        5900: "VNC",
        10000: "Webmin",
        9000: "Portainer",
    }

    portas_abertas = []
    for porta, servico in portas_comuns.items():
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.4)
                resultado = s.connect_ex((hostname, porta))
                if resultado == 0:
                    portas_abertas.append(f"{porta} ({servico})")
        except:
            continue

    return {
        "portas": (
            portas_abertas
            if portas_abertas
            else ["Nenhuma das 30 portas exposta."]
        )
    }


def simular_teste_vulnerabilidades(url):
    base_url = url.rstrip("/")
    brechas_detetadas = []
    paginas_expostas = []

    diretorios_criticos = [
        "/admin",
        "/login",
        "/.env",
        "/.git/HEAD",
        "/config.php",
        "/wp-admin",
        "/backup.sql",
        "/server-status",
    ]
    for caminho in diretorios_criticos:
        try:
            status_caminho = requests.head(
                base_url + caminho, timeout=3, allow_redirects=False
            ).status_code
            if status_caminho == 200:
                paginas_expostas.append(caminho)
        except:
            continue
    if paginas_expostas:
        brechas_detetadas.append(
            f"Diretórios expostos publicamente: {', '.join(paginas_expostas)}"
        )

    payloads_sqli = ["' OR '1'='1", "1' OR 1=1 --", "' UNION SELECT NULL --"]
    erros_sql = [
        "you have an error in your sql syntax",
        "unclosed quotation mark after the character string",
        "oracle error",
        "postgresql query failed",
        "driver exception",
        "sqlite3.operationalerror",
    ]

    sqli_vulneravel = False
    for payload in payloads_sqli:
        try:
            resposta_sqli = requests.get(f"{base_url}?id={payload}", timeout=3)
            conteudo_resposta = resposta_sqli.text.lower()
            if any(erro in conteudo_resposta for erro in erros_sql):
                sqli_vulneravel = True
                break
        except:
            continue
    if sqli_vulneravel:
        brechas_detetadas.append(
            "Brecha Grave: Vulnerável a Injeção de SQL (SQLi) no URL!"
        )

    payload_xss = "?q=<script>alert(1)</script>"
    try:
        resposta_xss = requests.get(base_url + payload_xss, timeout=3)
        if "<script>alert(1)</script>" in resposta_xss.text:
            brechas_detetadas.append(
                "Vulnerabilidade Potencial: Suscetível a ataques de Injeção XSS!"
            )
    except:
        pass

    return {
        "vulneravel": len(brechas_detetadas) > 0,
        "total_brechas": len(brechas_detetadas),
        "lista_brechas": (
            brechas_detetadas
            if brechas_detetadas
            else ["Nenhuma brecha crítica exposta detetada."]
        ),
    }


# ==========================================
# 3. MOTOR DO SCANNER (ANÁLISE PRINCIPAL)
# ==========================================
def analisar_site(url, status_streamlit, dados_anteriores=None):
    if st.session_state.primeira_execucao or not dados_anteriores:
        status_streamlit.update(
            label="🕵️ [Ronda Completa] A inspecionar certificado SSL/TLS...",
            state="running",
        )
        dados_ssl = extrair_dados_ssl(url)
        time.sleep(0.3)

        status_streamlit.update(
            label="🚪 [Ronda Completa] A escanear 30 portas de rede...",
            state="running",
        )
        dados_portas = verificar_portas_abertas(url)
        time.sleep(0.3)

        status_streamlit.update(
            label="💥 [Ronda Completa] A simular ataques (SQLi, XSS)...",
            state="running",
        )
        dados_ataques = simular_teste_vulnerabilidades(url)
        time.sleep(0.3)
    else:
        status_streamlit.update(
            label="⚡ [Modo Rápido] A reutilizar dados de SSL e Segurança...",
            state="running",
        )
        dados_ssl = dados_anteriores.get("ssl")
        dados_ataques = dados_anteriores.get("brechas")
        dados_portas = dados_anteriores.get("portas_rede")

    status_streamlit.update(
        label="📈 A medir estabilidade e latência HTTP...", state="running"
    )
    try:
        inicio = time.time()
        resposta = requests.get(url, timeout=5)
        tempo_resposta = int((time.time() - inicio) * 1000)
        status = "Online" if resposta.status_code == 200 else "Offline"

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
            if not dados_ssl["valido"]:
                vulnerabilidades.append(
                    f"Erro Crítico de SSL: {dados_ssl['erro']}"
                )
            if dados_ataques["vulneravel"]:
                vulnerabilidades.extend(dados_ataques["lista_brechas"])

            portas_vulneraveis = [
                p
                for p in dados_portas["portas"]
                if "SSH" in p or "MySQL" in p or "RDP" in p or "SMB" in p
            ]
            if portas_vulneraveis:
                vulnerabilidades.append(
                    f"Portas administrativas expostas: {', '.join(portas_vulneraveis)}"
                )

            nota = (
                "D"
                if dados_ataques["vulneravel"]
                else ("A" if len(vulnerabilidades) == 0 else "B")
            )
        else:
            vulnerabilidades = dados_anteriores.get("alertas", [])
            nota = dados_anteriores.get("nota_seguranca", "B")

        status_streamlit.update(
            label="💾 A atualizar gráfico e JSON...", state="running"
        )
        st.session_state.primeira_execucao = False

        return {
            "url": url,
            "data": datetime.now().strftime("%H:%M:%S"),
            "status": status,
            "codigo_http": resposta.status_code,
            "tempo_resposta_ms": tempo_resposta,
            "nota_seguranca": nota,
            "alertas": vulnerabilidades,
            "ssl": dados_ssl,
            "brechas": dados_ataques,
            "portas_rede": dados_portas,
        }
    except Exception:
        status_streamlit.update(label="🚨 Erro crítico na ligação HTTP.", state="error")
        
        return {
            "url": url,
            "data": datetime.now().strftime("%H:%M:%S"),
            "status": "Offline","codigo_http": 0,
            "tempo_resposta_ms": 0,
            "nota_seguranca": "F",
            "alertas": ["Servidor inacessível / Quebra de rede"],
            "ssl": dados_ssl,
            "brechas": dados_ataques,
            "portas_rede": dados_portas
            }

# ==========================================
# 4. CONFIGURAÇÃO VISUAL DA SIDEBAR (BARRA LATERAL)
# ==========================================
st.sidebar.header("⚙️ Configurações do Monitor")
url_input = st.sidebar.text_input("URL do site:", "google.com")
intervalo = st.sidebar.number_input("Intervalo (segundos):", min_value=1, value=5, step=1)

if url_input != st.session_state.ultimo_url:
    limpar_historico()
    st.session_state.ultimo_url = url_input

col_btn1, col_btn2 = st.sidebar.columns(2)
with col_btn1:
    if st.button("▶️ Iniciar", use_container_width=True):
        st.session_state.executando = True

with col_btn2:
    if st.button("⏹️ Parar", use_container_width=True):
        st.session_state.executando = False
        st.session_state.primeira_execucao = True

st.sidebar.divider()
if st.sidebar.button("🗑️ Reiniciar / Limpar JSON", type="primary"):
    limpar_historico()
    st.sidebar.success("Histórico apagado!")
    st.rerun()

# Mostrar o Estado Ativo/Parado na Sidebar
if st.session_state.executando:
    st.sidebar.markdown("🟢 Estado: Ativo")
else:
    st.sidebar.markdown("🔴 Estado: Parado")

# Elementos dinâmicos reservados no ecrã principal
alerta_som_placeholder = st.empty()
monitor_execucao_placeholder = st.empty()
conteudo_dinamico = st.empty()


# ==========================================
# 5. ATUALIZAÇÃO VISUAL DA INTERFACE
# ==========================================
def atualizar_interface_grafica():
    if os.path.exists(FICHEIRO_DADOS):
        with open(FICHEIRO_DADOS, "r", encoding="utf-8") as f:
            try:
                dados_historico = json.load(f)
            except:
                dados_historico = []

        if dados_historico:
            dados_filtrados = [d for d in dados_historico if d["url"] == url_input]
            
            if dados_filtrados:
                ultima_analise = dados_filtrados[-1]
                
                info_ssl = ultima_analise.get(
                    "ssl",
                    {
                        "valido": False,
                        "emissor": "N/A",
                        "expira_em": "N/A",
                        "dias_restantes": 0,
                    },
                )
                
                info_brechas = ultima_analise.get(
                    "brechas",
                    {
                        "vulneravel": False,
                        "total_brechas": 0,
                        "lista_brechas": [],
                    },
                )
                
                info_portas = ultima_analise.get("portas_rede", {"portas": []})
                
                if ultima_analise["status"] == "Offline":
                    st.error(f"🚨🚨 CRÍTICO: O SITE {ultima_analise['url']} ESTÁ OFFLINE! 🚨🚨")

                # DESENHAR AS MÉTRICAS AGORA DEBAIXO DO ESTADO NA SIDEBAR
                with st.sidebar:
                    st.sidebar.divider()
                    st.sidebar.subheader("📊 Métricas em Tempo Real")
                    
                    # Status e Latência
                    if ultima_analise["status"] == "Online":
                        st.sidebar.success(f"Status: Online (HTTP {ultima_analise['codigo_http']})")
                    else:
                        st.sidebar.error("Status: Offline")
                        
                    st.sidebar.metric(
                        label="Tempo de Resposta",
                        value=f"{ultima_analise['tempo_resposta_ms']} ms",
                    )

                    # SSL
                    st.sidebar.markdown("Infraestrutura SSL:")
                    if info_ssl["valido"]:
                        st.sidebar.metric(
                            label="Dias Restantes SSL",
                            value=f"{info_ssl['dias_restantes']} dias",
                        )
                    else:
                        st.sidebar.error("❌ SSL Inválido")

                    # Segurança Geral
                    st.sidebar.metric(
                        label="Avaliação Geral",
                        value=ultima_analise["nota_seguranca"],
                    )
                    
                    if info_brechas["vulneravel"]:
                        st.sidebar.error(f"⚠️ {info_brechas['total_brechas']} Falha(s) Detetada(s)!")

                    # Bloco de Portas Abertas na Sidebar
                    st.sidebar.markdown("---")
                    st.sidebar.markdown("### 🚪 Portas Abertas Detetadas")
                    for porta in info_portas["portas"]:
                        if "SSH" in porta or "MySQL" in porta or "RDP" in porta or "SMB" in porta:
                            st.sidebar.warning(f"🔓 {porta}")
                        else:
                            st.sidebar.caption(f"ℹ️ {porta}")

                # ÁREA PRINCIPAL: Apenas o Gráfico Amplo
                with conteudo_dinamico.container():
                    st.subheader(f"📈 Histórico de Estabilidade: {ultima_analise['url']}")
                    df = pd.DataFrame(dados_filtrados)
                    df_grafico = df[["data", "tempo_resposta_ms"]].set_index("data")
                    st.line_chart(df_grafico)

# Carregar dados existentes se existirem ao abrir o app
atualizar_interface_grafica()


# ==========================================
# 6. LOOP DE EXECUÇÃO EM SEGUNDO PLANO
# ==========================================
ultima_analise_memoria = None

while st.session_state.executando:
    with monitor_execucao_placeholder.container():
        with st.status("🚀 A iniciar verificação...", expanded=False) as status_painel:
            novo_resultado = analisar_site(url_input, status_painel, ultima_analise_memoria)
            ultima_analise_memoria = novo_resultado
            
            label_modo = (
                "Ronda Completa Realizada"
                if st.session_state.primeira_execucao
                else "Tempo de Resposta Atualizado"
            )
            
            status_painel.update(
                label=f"✅ {label_modo} às {novo_resultado['data']}!",
                state="complete",
            )

    if novo_resultado["status"] == "Offline":
        som_html = """<audio autoplay><source src="https://google.com" type="audio/ogg"></audio>"""
        alerta_som_placeholder.markdown(som_html, unsafe_allow_html=True)
    else:
        alerta_som_placeholder.empty()

    if os.path.exists(FICHEIRO_DADOS):
        with open(FICHEIRO_DADOS, "r", encoding="utf-8") as f:
            try:
                historico = json.load(f)
                if not isinstance(historico, list):
                    historico = []
            except:
                historico = []
    else:
        historico = []

    historico.append(novo_resultado)
    with open(FICHEIRO_DADOS, "w", encoding="utf-8") as f:
        json.dump(historico, f, indent=4, ensure_ascii=False)

    atualizar_interface_grafica()
    time.sleep(intervalo)
    monitor_execucao_placeholder.empty()    