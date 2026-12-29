# -*- coding: utf-8 -*-
"""Testador de conexão: PC/notebook <-> NPort <-> ADRACS (DTCEA-FZ).

Requer Windows e Python 3.8+. Usa somente a biblioteca padrão.
O monitoramento serial lê contadores pelo console Telnet, sem enviar dados ao RCSI.
"""
import csv, ctypes, datetime, ipaddress, json, os, queue, re, shutil, socket
import subprocess, sys, threading, time, webbrowser
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

WIN = os.name == "nt"
PASTA = os.path.dirname(os.path.abspath(sys.argv[0]))
BACKUP_REDE = os.path.join(PASTA, "rede_backup.json")
SECAO = "RCSI TCP NPort"
BG, CARD, FG, SUB = "#02060f", "#0a1628", "#d6f5ff", "#5b8aa6"
CIANO, GRADE = "#00e5ff", "#0f2a44"
ROTULOS = {"espera": "STANDBY", "rodando": "SCAN", "ok": "GO",
           "aviso": "ATENÇÃO", "falha": "NO-GO"}
CORES = {"espera": "#1f3a52", "rodando": "#0077b6", "ok": "#00a86b",
         "aviso": "#c97a00", "falha": "#d62839"}
TESTES = [("rede", "1. Placa e IP do PC/NOTEBOOK"), ("ping", "2. Ping (perda de pacotes)"),
          ("arp", "3. Endereço MAC (ARP)"), ("tcp", "4. Porta TCP principal"),
          ("portas", "5. Outras portas"), ("netstat", "6. Conexão do ADRACS"),
          ("ini", "7. Adracs.ini"), ("serial", "8. Enlace serial RCSI ↔ NPort")]


# ---------------------------------------------------------------- sistema
def rodar(cmd, timeout=20):
    """Executa um comando e devolve (código, saída)."""
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout,
                           encoding="oem" if WIN else "utf-8", errors="replace",
                           creationflags=0x08000000 if WIN else 0)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def eh_admin():
    return WIN and bool(ctypes.windll.shell32.IsUserAnAdmin())


def placas():
    _, s = rodar(["netsh", "interface", "ipv4", "show", "interfaces"])
    nomes = []
    for linha in s.splitlines():
        p = linha.split(None, 4)
        if len(p) == 5 and p[0].isdigit() and "Loopback" not in p[4]:
            nomes.append(p[4].strip())
    return nomes


def config_placa(nome):
    """DHCP, IPs, máscaras e gateway da placa (independe do idioma do Windows)."""
    n = nome.replace("'", "''")
    ps = ("$a=Get-WmiObject Win32_NetworkAdapter | ?{$_.NetConnectionID -eq '%s'};"
          "$c=Get-WmiObject Win32_NetworkAdapterConfiguration | ?{$_.Index -eq $a.Index};"
          "if($c){'{0}|{1}|{2}|{3}' -f $c.DHCPEnabled,($c.IPAddress -join ','),"
          "($c.IPSubnet -join ','),($c.DefaultIPGateway -join ',')}" % n)
    _, s = rodar(["powershell", "-NoProfile", "-Command", ps], 30)
    for linha in s.splitlines():
        p = linha.strip().split("|")
        if len(p) == 4 and p[0] in ("True", "False"):
            pares = [(i, m) for i, m in zip(p[1].split(","), p[2].split(",")) if "." in i]
            gw = next((g for g in p[3].split(",") if "." in g), "")
            return {"placa": nome, "dhcp": p[0] == "True", "ips": pares, "gw": gw}
    return None


def ping_uma(ip):
    _, s = rodar(["ping", "-n" if WIN else "-c", "1", "-w", "1000" if WIN else "1", ip], 5)
    return "TTL=" in s.upper()


def latencia(ip):
    """Latência de um ping em ms, ou None se não houver resposta."""
    _, s = rodar(["ping", "-n" if WIN else "-c", "1", "-w", "1000" if WIN else "1", ip], 5)
    for linha in s.splitlines():
        if "TTL=" in linha.upper():
            m = re.search(r"[=<]\s*([\d.]+)\s*ms", linha)
            return float(m.group(1)) if m else 0.0
    return None


def ip_de_origem(destino):
    """IP local que o Windows usa para chegar ao destino (não envia pacotes)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.connect((destino, 9))
            return u.getsockname()[0]
    except OSError:
        return None


def porta_aberta(ip, porta, timeout=3):
    try:
        with socket.create_connection((ip, porta), timeout):
            return True, "aberta"
    except socket.timeout:
        return False, "sem resposta (tempo esgotado)"
    except ConnectionRefusedError:
        return False, "recusada"
    except OSError as e:
        return False, str(e)


def conexoes(ip, porta):
    """Linhas do netstat com conexão estabelecida para ip:porta."""
    _, s = rodar(["netstat", "-ano"])
    alvo = "%s:%s" % (ip, porta)
    return [l.strip() for l in s.splitlines()
            if alvo in l.split() and ("ESTABLISHED" in l or "ESTABELECID" in l)]


def ler_ini(caminho):
    secoes, atual = {}, None
    with open(caminho, encoding="latin-1") as f:
        for linha in f:
            linha = linha.strip()
            m = re.match(r"\[(.+)\]$", linha)
            if m:
                atual = secoes.setdefault(m.group(1).strip(), {})
            elif atual is not None and "=" in linha and not linha.startswith(";"):
                k, v = linha.split("=", 1)
                atual[k.strip().lower()] = v.strip()
    return secoes


def _telnet_texto(dados):
    texto = dados.decode("latin-1", "replace")
    texto = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", texto)
    return texto.replace("\x00", "").replace("\r", "")


class TelnetLeitura:
    def __init__(self, ip, timeout=5, porta=23):
        self.sock = socket.create_connection((ip, porta), timeout)
        self.sock.settimeout(0.5)
        self.pendentes = b""

    def fechar(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _processar(self, dados):
        self.pendentes += dados
        saida, resposta = bytearray(), bytearray()
        i = 0
        while i < len(self.pendentes):
            if self.pendentes[i] != 255:
                saida.append(self.pendentes[i])
                i += 1
                continue
            if i + 1 >= len(self.pendentes):
                break
            cmd = self.pendentes[i + 1]
            if cmd == 255:
                saida.append(255)
                i += 2
                continue
            if cmd in (251, 252, 253, 254):
                if i + 2 >= len(self.pendentes):
                    break
                opcao = self.pendentes[i + 2]
                if cmd in (251, 252):
                    resposta += bytes((255, 254, opcao))
                else:
                    resposta += bytes((255, 252, opcao))
                i += 3
                continue
            if cmd == 250:
                try:
                    fim = self.pendentes.index(b"\xff\xf0", i + 2)
                except ValueError:
                    break
                i = fim + 2
                continue
            i += 2
        self.pendentes = self.pendentes[i:]
        if resposta:
            self.sock.sendall(resposta)
        return bytes(saida)

    def ler(self, padroes=("selecting",), timeout=5):
        fim = time.time() + timeout
        dados = b""
        while time.time() < fim:
            try:
                parte = self.sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not parte:
                break
            dados += self._processar(parte)
            texto = _telnet_texto(dados).lower()
            if any(p in texto for p in padroes):
                break
        return _telnet_texto(dados)

    def enviar(self, texto):
        self.sock.sendall(texto.encode("latin-1") + b"\r\n")


def _opcao_menu(texto, procurados, exclusoes=()):
    opcoes = []
    for padrao in (r"(?im)^\s*\(([0-9A-Za-z]+)\)\s+([^\r\n]+)",
                   r"(?im)^\s*([0-9A-Za-z]+)\)\s+([^\r\n]+)"):
        opcoes += [(m.group(1), m.group(2)) for m in re.finditer(padrao, texto)]
    for chave, rotulo in opcoes:
        upper = rotulo.upper()
        if any(p in upper for p in procurados) and not any(e in upper for e in exclusoes):
            return chave
    return None


def _valor_rotulo(texto, rotulos):
    for rotulo in rotulos:
        m = re.search(r"(?i)(?<![A-Z0-9_])" + re.escape(rotulo) + r"\s*[:=]?\s*(\d+)", texto)
        if m:
            return int(m.group(1))
    return None


def contadores_de_texto(texto, porta):
    for linha in texto.splitlines():
        campos = linha.split()
        if not campos or not campos[0].isdigit() or int(campos[0]) != porta:
            continue
        numeros = [int(c) for c in campos if c.isdigit()]
        if len(numeros) >= 5:
            return {"porta": porta, "tx_cnt": numeros[1], "rx_cnt": numeros[2],
                    "tx_total": numeros[3], "rx_total": numeros[4]}
    tx_total = _valor_rotulo(texto, ("TxTotalCnt", "Tx TotalCnt", "Tx bytes", "Tx Bytes"))
    rx_total = _valor_rotulo(texto, ("RxTotalCnt", "Rx TotalCnt", "Rx bytes", "Rx Bytes"))
    tx_cnt = _valor_rotulo(texto, ("TxCnt", "Tx cnt"))
    rx_cnt = _valor_rotulo(texto, ("RxCnt", "Rx cnt"))
    if tx_total is None:
        tx_total = tx_cnt
    if rx_total is None:
        rx_total = rx_cnt
    if tx_total is None or rx_total is None:
        return None
    return {"porta": porta, "tx_cnt": tx_cnt, "rx_cnt": rx_cnt,
            "tx_total": tx_total, "rx_total": rx_total}


def _ler_caminho_telnet(ip, senha, porta_serial, caminho, porta_telnet=23):
    link = TelnetLeitura(ip, porta=porta_telnet)
    try:
        texto = link.ler(padroes=("selecting", "keyin your password", "enter password"), timeout=6)
        lower = texto.lower()
        if "keyin your password" in lower or "enter password" in lower:
            if not senha:
                raise RuntimeError("O NPort solicita a senha do console Telnet.")
            link.enviar(senha)
            texto = link.ler(padroes=("selecting", "keyin your password", "enter password"), timeout=6)
            lower = texto.lower()
            if "keyin your password" in lower or "invalid password" in lower:
                raise RuntimeError("Senha do console Telnet inválida.")
        for indice, (procurados, exclusoes) in enumerate(caminho):
            chave = _opcao_menu(texto, procurados, exclusoes)
            if not chave:
                raise RuntimeError("Menu %s não encontrado no console." % "/".join(procurados))
            link.enviar(chave)
            if indice == len(caminho) - 1:
                texto = link.ler(padroes=("selecting", "select port", "port number"), timeout=5)
            else:
                texto = link.ler(timeout=5)
        if re.search(r"(?i)(select|enter|informe|digite).{0,30}(port|porta)|^\s*(port|porta)\s*(number|no\.?)?\s*[:>]\s*$",
                     texto, re.M):
            link.enviar(str(porta_serial))
            texto += link.ler(timeout=5)
        contadores = contadores_de_texto(texto, porta_serial)
        if not contadores:
            raise RuntimeError("Contadores Tx/Rx não encontrados na resposta do console.")
        return contadores
    finally:
        link.fechar()


def telnet_ler_contadores(ip, porta_serial=1, senha="", porta_telnet=23):
    caminhos = [
        [(["MONITOR"], []), (["ASYNC"], ["SETTING"])],
        [(["SERIAL SET"], []), (["TX/RX BYTES", "TX RX BYTES"], [])]
    ]
    erros = []
    for caminho in caminhos:
        try:
            return _ler_caminho_telnet(ip, senha, porta_serial, caminho, porta_telnet)
        except (OSError, RuntimeError) as e:
            erros.append(str(e))
    raise RuntimeError(" | ".join(erros))


def avaliar_serial(primeiro, segundo):
    rx = segundo["rx_total"] - primeiro["rx_total"]
    tx = segundo["tx_total"] - primeiro["tx_total"]
    det = "RCSI→NPort Rx %d→%d (%+d) | NPort→RCSI Tx %d→%d (%+d)" % (
        primeiro["rx_total"], segundo["rx_total"], rx,
        primeiro["tx_total"], segundo["tx_total"], tx)
    if rx < 0 or tx < 0:
        return "aviso", det + " | contador reiniciado durante a amostra"
    if rx > 0 and tx > 0:
        return "ok", det + " | tráfego serial bidirecional detectado"
    if rx > 0:
        return "aviso", det + " | dados chegaram do RCSI, mas sem resposta detectada no retorno"
    if tx > 0:
        return "falha", det + " | NPort envia ao RCSI, mas nada chega da entrada serial"
    return "aviso", det + " | sem variação no período; repita com o ADRACS logado"


# ---------------------------------------------------------------- tracert
def _icmp(ip, ttl, timeout=1000):
    """Um eco ICMP com TTL (API do Windows). Devolve (ip_resposta, ms, status)."""
    from ctypes import wintypes as w

    class Opcoes(ctypes.Structure):
        _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                    ("Size", ctypes.c_ubyte), ("Data", ctypes.c_void_p)]

    class Resposta(ctypes.Structure):
        _fields_ = [("Address", w.DWORD), ("Status", w.DWORD), ("Rtt", w.DWORD),
                    ("DataSize", w.WORD), ("Reserved", w.WORD), ("Data", ctypes.c_void_p),
                    ("Options", Opcoes)]

    api = ctypes.WinDLL("iphlpapi", use_last_error=True)
    api.IcmpCreateFile.restype = w.HANDLE
    api.IcmpCloseHandle.argtypes = [w.HANDLE]
    api.IcmpSendEcho.argtypes = [w.HANDLE, w.DWORD, ctypes.c_void_p, w.WORD,
                                 ctypes.c_void_p, ctypes.c_void_p, w.DWORD, w.DWORD]
    h = api.IcmpCreateFile()
    try:
        dados = b"x" * 32
        buf = ctypes.create_string_buffer(1024)
        destino = int.from_bytes(socket.inet_aton(ip), "little")
        opc = Opcoes(ttl, 0, 0, 0, None)
        t0 = time.perf_counter()
        n = api.IcmpSendEcho(h, destino, dados, len(dados), ctypes.byref(opc), buf, 1024, timeout)
        ms = (time.perf_counter() - t0) * 1000
        if not n:
            return None, None, ctypes.get_last_error()
        r = Resposta.from_buffer_copy(buf)
        return socket.inet_ntoa(r.Address.to_bytes(4, "little")), ms, r.Status
    finally:
        api.IcmpCloseHandle(h)


class TraceWin(tk.Toplevel):
    COLUNAS = (("salto", 55), ("ip", 125), ("nome", 190), ("env", 55), ("perda", 70),
               ("ultimo", 70), ("min", 65), ("med", 65), ("max", 65), ("jitter", 65),
               ("estado", 160))
    TITULOS = ("SALTO", "IP", "NOME", "ENV.", "PERDA", "ATUAL", "MÍN", "MÉD", "MÁX",
               "JITTER", "SITUAÇÃO")

    def __init__(self, pai, ip):
        super().__init__(pai)
        self.title("Rota até o destino | tracert interativo")
        self.geometry("1100x640")
        self.configure(bg=BG)
        self.fila, self.ligado = queue.Queue(), threading.Event()
        self.saltos, self.nomes, self.sel = {}, {}, None
        topo = tk.Frame(self, bg=BG)
        topo.pack(fill="x", padx=12, pady=10)
        tk.Label(topo, text="◉ ROTA", bg=BG, fg=CIANO,
                 font=("Consolas", 15, "bold")).pack(side="left", padx=(0, 16))
        self.v = {}
        for k, rot, val, larg in (("ip", "IP/nome", ip, 18), ("max", "Máx. saltos", "30", 4),
                                  ("rod", "Rodadas (0 = contínuo)", "0", 5)):
            tk.Label(topo, text=rot, bg=BG, fg=SUB).pack(side="left")
            self.v[k] = tk.StringVar(value=val)
            tk.Entry(topo, textvariable=self.v[k], width=larg, bg=CARD, fg=FG, relief="flat",
                     insertbackground=FG).pack(side="left", padx=(4, 12), ipady=4)
        for txt, cmd, cor in (("▶ Rastrear", self.iniciar, CORES["ok"]),
                              ("■ Parar", self.ligado.clear, CORES["falha"]),
                              ("Exportar CSV", self.exportar, "#334155")):
            tk.Button(topo, text=txt, command=cmd, bg=cor, fg="white", relief="flat",
                      font=("Segoe UI", 9, "bold"), padx=10, pady=5).pack(side="left", padx=3)
        self.mapa = tk.Canvas(self, height=170, bg="#000a12", highlightthickness=1,
                              highlightbackground=GRADE)
        self.mapa.pack(fill="x", padx=12)
        xs = ttk.Scrollbar(self, orient="horizontal", command=self.mapa.xview)
        xs.pack(fill="x", padx=12)
        self.mapa.configure(xscrollcommand=xs.set)
        st = ttk.Style(self)
        st.configure("Rota.Treeview", background=CARD, fieldbackground=CARD, foreground=FG,
                     rowheight=24, font=("Consolas", 10))
        st.configure("Rota.Treeview.Heading", background=GRADE, foreground=CIANO,
                     font=("Consolas", 9, "bold"))
        self.tab = ttk.Treeview(self, columns=[c for c, _ in self.COLUNAS], show="headings",
                                height=7, style="Rota.Treeview")
        for (c, larg), t in zip(self.COLUNAS, self.TITULOS):
            self.tab.heading(c, text=t)
            self.tab.column(c, width=larg, anchor="w" if c in ("ip", "nome", "estado") else "center")
        for tag, cor in (("ok", "#7CFFB2"), ("aviso", "#ffc857"), ("falha", "#ff6b7a")):
            self.tab.tag_configure(tag, foreground=cor)
        self.tab.pack(fill="both", expand=True, padx=12, pady=8)
        self.tab.bind("<<TreeviewSelect>>", self.selecionar)
        self.graf = tk.Canvas(self, height=90, bg="#000a12", highlightthickness=1,
                              highlightbackground=GRADE)
        self.graf.pack(fill="x", padx=12)
        self.resumo = tk.Label(self, text="Digite o destino e clique em Rastrear.", bg=CARD,
                               fg=FG, pady=7, wraplength=1060, font=("Segoe UI", 10, "bold"))
        self.resumo.pack(fill="x", padx=12, pady=8)
        self.bind("<Return>", lambda e: self.iniciar())
        self.protocol("WM_DELETE_WINDOW", self.fechar)
        self.consumir()

    def fechar(self):
        self.ligado.clear()
        self.destroy()

    def iniciar(self):
        try:
            maximo, rodadas = int(self.v["max"].get()), int(self.v["rod"].get())
            alvo = self.v["ip"].get().strip()
            if not alvo or not 1 <= maximo <= 64 or rodadas < 0:
                raise ValueError
        except ValueError:
            messagebox.showerror("Dados", "Informe destino, saltos de 1 a 64 e rodadas ≥ 0.",
                                 parent=self)
            return
        self.ligado.clear()
        self.ligado, self.fila = threading.Event(), queue.Queue()
        self.ligado.set()
        self.saltos, self.sel = {}, None
        self.tab.delete(*self.tab.get_children())
        self.resumo.config(text="Rastreando %s..." % alvo, bg="#0077b6")
        threading.Thread(target=self.trabalhar, daemon=True,
                         args=(alvo, maximo, rodadas, self.ligado, self.fila)).start()

    def trabalhar(self, alvo, maximo, rodadas, ligado, fila):
        try:
            ip = socket.gethostbyname(alvo)
            fim, feitas = maximo, 0
            while ligado.is_set() and (not rodadas or feitas < rodadas):
                for ttl in range(1, fim + 1):
                    if not ligado.is_set():
                        break
                    de, ms, status = _icmp(ip, ttl)
                    if status not in (0, 11013):  # 11013 = TTL expirado no caminho
                        ms = None
                    fila.put(("salto", (ttl, de, ms, status, ip)))
                    if de and status != 11013:  # destino ou "inalcançável"
                        fim = ttl
                        break
                feitas += 1
                time.sleep(1)
            fila.put(("fim", None))
        except Exception as e:
            fila.put(("erro", str(e)))

    def resolver(self, ip):
        try:
            self.nomes[ip] = socket.gethostbyaddr(ip)[0]
        except OSError:
            self.nomes[ip] = "-"

    def consumir(self):
        mudou = False
        while not self.fila.empty():
            tipo, d = self.fila.get()
            if tipo == "salto":
                ttl, de, ms, status, destino = d
                h = self.saltos.setdefault(ttl, {"ip": None, "env": 0, "t": [], "destino": False})
                h["env"] += 1
                if de:
                    h["ip"] = de
                    h["destino"] = de == destino and status == 0
                    if de not in self.nomes:
                        self.nomes[de] = "..."
                        threading.Thread(target=self.resolver, args=(de,), daemon=True).start()
                h["t"] = (h["t"] + [ms])[-500:]
                mudou = True
            elif tipo == "erro":
                self.resumo.config(text="Erro: " + d, bg=CORES["falha"])
                self.ligado.clear()
            else:
                self.ligado.clear()
                mudou = True
        if mudou:
            self.atualizar()
        self.after(200, self.consumir)

    def estatistica(self, ttl):
        h = self.saltos[ttl]
        bons = [x for x in h["t"] if x is not None]
        perda = 100.0 * (len(h["t"]) - len(bons)) / max(len(h["t"]), 1)
        dif = [abs(a - b) for a, b in zip(bons, bons[1:])]
        f = lambda x: "%.1f" % x if x is not None else "-"
        tag = "falha" if not bons else "aviso" if perda else "ok"
        silencioso = not bons and any(x["destino"] for n, x in self.saltos.items() if n > ttl)
        if silencioso:  # roteador que não responde, mas encaminha
            tag = "aviso"
        situ = ("DESTINO" if h["destino"] else "salto") + (
            " não responde (normal)" if silencioso else " sem resposta" if not bons else " com perda" if perda else " OK")
        return (ttl, h["ip"] or "*", self.nomes.get(h["ip"], "-"), h["env"], "%.0f%%" % perda,
                f(h["t"][-1]), f(min(bons) if bons else None),
                f(sum(bons) / len(bons) if bons else None), f(max(bons) if bons else None),
                f(sum(dif) / len(dif) if dif else None), situ), tag

    def atualizar(self):
        c = self.mapa
        c.delete("all")
        c.create_oval(20, 55, 70, 105, outline=CIANO, width=3)
        c.create_text(45, 122, text="ESTE PC", fill=FG, font=("Consolas", 9, "bold"))
        x = 70
        for ttl in sorted(self.saltos):
            v, tag = self.estatistica(ttl)
            cor = {"ok": "#00e58a", "aviso": "#ffb000", "falha": "#ff4d5e"}[tag]
            c.create_line(x, 80, x + 100, 80, fill=cor, width=4, arrow="last")
            c.create_text(x + 50, 64, text=v[5] + " ms", fill=FG, font=("Consolas", 9))
            x += 100
            c.create_oval(x, 55, x + 50, 105, outline=cor, width=3, fill=CARD)
            c.create_text(x + 25, 80, text="★" if self.saltos[ttl]["destino"] else str(ttl),
                          fill=cor, font=("Consolas", 14, "bold"))
            c.create_text(x + 25, 122, text=v[1], fill=FG, font=("Consolas", 9))
            c.create_text(x + 25, 140, text="perda " + v[4], fill=cor, font=("Consolas", 9))
            x += 50
            if self.tab.exists(str(ttl)):
                self.tab.item(str(ttl), values=v, tags=(tag,))
            else:
                self.tab.insert("", "end", iid=str(ttl), values=v, tags=(tag,))
        c.configure(scrollregion=(0, 0, x + 80, 170))
        if self.saltos:
            ult = max(self.saltos)
            v, tag = self.estatistica(ult)
            if self.saltos[ult]["destino"]:
                texto = "Destino alcançado em %d salto(s). Média %s ms, perda %s, jitter %s ms." % (
                    ult, v[7], v[4], v[9])
            else:
                texto, tag = "Destino ainda não alcançado (%d saltos testados)." % ult, "aviso"
            if not self.ligado.is_set():
                texto += "  Rastreio encerrado."
            self.resumo.config(text=texto, bg=CORES[tag])
        self.grafico()

    def selecionar(self, _):
        s = self.tab.selection()
        self.sel = int(s[0]) if s else None
        self.grafico()

    def grafico(self):
        g = self.graf
        g.delete("all")
        ttl = self.sel or (max(self.saltos) if self.saltos else None)
        if ttl not in self.saltos:
            return
        t = self.saltos[ttl]["t"][-80:]
        topo = max([x for x in t if x is not None] + [5])
        larg = g.winfo_width() / 80.0
        for i, x in enumerate(t):
            alt = 62 if x is None else max(2, 62 * x / topo)
            g.create_rectangle(i * larg + 1, 86 - alt, (i + 1) * larg - 1, 86, outline="",
                               fill="#d62839" if x is None else CIANO)
        g.create_text(8, 11, anchor="w", fill=FG, font=("Consolas", 9, "bold"),
                      text="HISTÓRICO DO SALTO %d  (escala %.1f ms; vermelho = sem resposta)" % (ttl, topo))

    def exportar(self):
        if not self.saltos:
            return
        f = filedialog.asksaveasfilename(parent=self, defaultextension=".csv",
                                         initialfile="rota_%s.csv" % time.strftime("%Y%m%d_%H%M"))
        if f:
            with open(f, "w", encoding="utf-8-sig", newline="") as arq:
                escritor = csv.writer(arq, delimiter=";")
                escritor.writerow(self.TITULOS)
                escritor.writerows(self.estatistica(t)[0] for t in sorted(self.saltos))


# ---------------------------------------------------------------- interface
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Testador NPort | DTCEA-FZ")
        self.geometry("1180x740")
        self.minsize(1080, 700)
        if WIN:
            self.state("zoomed")
        self.configure(bg=BG)
        self.fila = queue.Queue()
        self.ocupado = False
        self.resultados = {}
        self.parar = threading.Event()
        self.monitor = threading.Event()
        self.amostras, self.fase = [], 0
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure("TProgressbar", background=CORES["rodando"], troughcolor=CARD)
        self._montar()
        self.after(100, self._consumir)
        self.atualizar_placas()
        self.animar()

    def _botao(self, pai, texto, cmd, cor="#334155"):
        b = tk.Button(pai, text=texto, command=cmd, bg=cor, fg="white", relief="flat",
                      activebackground=CORES["rodando"], activeforeground="white",
                      font=("Segoe UI", 9, "bold"), padx=10, pady=6, cursor="hand2")
        b.pack(side="left", padx=3)
        return b

    def _montar(self):
        topo = tk.Frame(self, bg=BG)
        topo.pack(fill="x", padx=14, pady=(8, 2))
        tk.Label(topo, text="◉ CENTRO DE CONTROLE  //  ENLACE RCSI-FZ", bg=BG, fg=CIANO,
                 font=("Consolas", 17, "bold")).pack(side="left")
        self.relogio = tk.Label(topo, bg=BG, fg=FG, font=("Consolas", 12, "bold"))
        self.relogio.pack(side="right")
        self.desenho = tk.Canvas(self, height=112, bg=BG, highlightthickness=1,
                                 highlightbackground=GRADE)
        self.desenho.pack(fill="x", padx=14)
        self.estado_link = "espera"
        self.estado_serial = "espera"
        self.serial_det = "aguardando teste"
        self.senha_console = tk.StringVar()

        campos = tk.Frame(self, bg=BG)
        campos.pack(fill="x", padx=14, pady=4)
        self.v = {}
        for i, (k, rotulo, padrao, larg) in enumerate([
                ("ip", "IP do NPort", "10.26.94.29", 15), ("porta", "Porta TCP", "4001", 7),
                ("nb", "IP do PC/NOTEBOOK", "10.26.94.30", 15),
                ("masc", "Máscara", "255.255.255.0", 15), ("qtd", "Nº de pings", "50", 6)]):
            tk.Label(campos, text=rotulo, bg=BG, fg=SUB).grid(row=0, column=i, sticky="w", padx=4)
            self.v[k] = tk.StringVar(value=padrao)
            tk.Entry(campos, textvariable=self.v[k], width=larg, bg=CARD, fg=FG,
                     insertbackground=FG, relief="flat").grid(row=1, column=i, padx=4, ipady=4)
        tk.Label(campos, text="Placa de rede", bg=BG, fg=SUB).grid(row=0, column=5, sticky="w")
        self.cb = ttk.Combobox(campos, width=24, state="readonly")
        self.cb.grid(row=1, column=5, padx=4)

        cfg_serial = tk.Frame(self, bg=BG)
        cfg_serial.pack(fill="x", padx=14, pady=2)
        tk.Label(cfg_serial, text="Porta serial do NPort:", bg=BG, fg=SUB).pack(side="left")
        self.v["nport_porta"] = tk.StringVar(value="1")
        tk.Entry(cfg_serial, textvariable=self.v["nport_porta"], width=4, bg=CARD, fg=FG,
                 insertbackground=FG, relief="flat").pack(side="left", padx=4, ipady=3)
        tk.Label(cfg_serial, text="  Senha do console Telnet (opcional; enviada em texto claro):",
                 bg=BG, fg=SUB).pack(side="left")
        tk.Entry(cfg_serial, textvariable=self.senha_console, width=20, show="•", bg=CARD, fg=FG,
                 insertbackground=FG, relief="flat").pack(side="left", padx=4, ipady=3)

        ini = tk.Frame(self, bg=BG)
        ini.pack(fill="x", padx=14, pady=2)
        tk.Label(ini, text="Adracs.ini:", bg=BG, fg=SUB).pack(side="left")
        self.v["ini"] = tk.StringVar()
        tk.Entry(ini, textvariable=self.v["ini"], bg=CARD, fg=FG, insertbackground=FG,
                 relief="flat").pack(side="left", fill="x", expand=True, padx=6, ipady=4)
        self._botao(ini, "Procurar", self.escolher_ini)
        self._botao(ini, "Criar seção TCP", self.criar_secao)

        barra = tk.Frame(self, bg=BG)
        barra.pack(fill="x", padx=11, pady=8)
        self._botao(barra, "▶  TESTAR TUDO", self.testar, CORES["ok"])
        self._botao(barra, "■  Parar", self.parar.set, CORES["falha"])
        self._botao(barra, "Aplicar IP de teste", self.aplicar_ip)
        self._botao(barra, "Restaurar rede", self.restaurar)
        self._botao(barra, "Página web", self.abrir_web)
        self._botao(barra, "Salvar relatório", self.salvar)
        self._botao(barra, "⇢ Tracert", lambda: TraceWin(self, self.v["ip"].get()), "#6d28d9")
        self.bt_mon = self._botao(barra, "◉ Telemetria ao vivo", self.alternar_monitor, "#0077b6")

        self.prog = ttk.Progressbar(self, maximum=len(TESTES))
        self.prog.pack(fill="x", padx=14)
        self.veredito = tk.Label(self, text="Clique em TESTAR TUDO", bg=CARD, fg=FG,
                                 font=("Segoe UI", 11, "bold"), pady=8, wraplength=980)
        self.veredito.pack(fill="x", padx=14, pady=(0, 10), side="bottom")
        corpo = tk.Frame(self, bg=BG)
        corpo.pack(fill="both", expand=True, padx=14, pady=4)
        cartoes = tk.Frame(corpo, bg=BG)
        cartoes.pack(side="left", fill="y")
        self.cartoes = {}
        for chave, nome in TESTES:
            f = tk.Frame(cartoes, bg=CARD)
            f.pack(fill="x", pady=1)
            selo = tk.Label(f, text="STANDBY", width=9, bg=CORES["espera"], fg="white",
                            font=("Segoe UI", 8, "bold"))
            selo.pack(side="left", fill="y")
            tk.Label(f, text=nome, bg=CARD, fg=FG, anchor="w", width=30,
                     font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=8)
            det = tk.Label(f, text="-", bg=CARD, fg=SUB, anchor="w", width=50,
                           justify="left", wraplength=360)
            det.pack(anchor="w", padx=8, pady=0)
            self.cartoes[chave] = (selo, det)
        direita = tk.Frame(corpo, bg=BG)
        direita.pack(side="left", fill="both", expand=True, padx=(10, 0))
        self.grafico = tk.Canvas(direita, height=160, bg="#000a12", highlightthickness=1,
                                 highlightbackground=GRADE)
        self.grafico.pack(fill="x", pady=(0, 6))
        self.log = tk.Text(direita, height=8, bg="#000a12", fg="#7CFFB2", relief="flat",
                           font=("Consolas", 9), wrap="word")
        self.log.pack(fill="both", expand=True)

    def animar(self):
        agora = datetime.datetime.now()
        utc = datetime.datetime.now(datetime.timezone.utc)
        self.relogio.config(text="LOCAL %s   UTC %s" % (agora.strftime("%H:%M:%S"),
                                                        utc.strftime("%H:%M:%S")))
        c, w = self.desenho, self.desenho.winfo_width()
        c.delete("all")
        for x in range(0, w, 28):
            c.create_line(x, 0, x, 114, fill=GRADE)
        for y in range(0, 114, 28):
            c.create_line(0, y, w, y, fill=GRADE)
        cor = CORES[self.estado_link]
        cor_serial = CORES[self.estado_serial]
        meio = w // 2
        nos = ((14, "RCSI 447", "PORT 9", cor_serial),
               (meio - 95, "NPort", self.v["ip"].get(), cor),
               (w - 204, "PC/NOTEBOOK", self.v["nb"].get(), cor))
        for x, t, sub, borda in nos:
            c.create_rectangle(x, 24, x + 190, 90, fill=CARD, outline=borda, width=2)
            c.create_text(x + 95, 46, text=t, fill=FG, font=("Consolas", 13, "bold"))
            c.create_text(x + 95, 70, text=sub, fill=CIANO, font=("Consolas", 10))
        if self.estado_serial == "espera":
            c.create_line(204, 57, meio - 95, 57, fill=SUB, width=2, dash=(6, 4))
        else:
            c.create_line(204, 57, meio - 95, 57, fill=cor_serial, width=4)
        resumo = self.serial_det if len(self.serial_det) <= 58 else self.serial_det[:55] + "..."
        c.create_text((meio + 109) // 2, 34, width=max(120, meio - 220),
                      text="SERIAL %s | %s" % (ROTULOS[self.estado_serial], resumo),
                      fill=cor_serial, font=("Consolas", 8))
        ini, fim = meio + 95, w - 204
        c.create_line(ini, 57, fim, 57, fill=cor, width=4)
        c.create_text((ini + fim) // 2, 40, text="TCP/IP • RJ45", fill=SUB, font=("Consolas", 9))
        if self.estado_serial == "ok" and meio - 95 > 204:
            for i in range(3):
                x = 204 + (self.fase + i * (meio - 95 - 204) / 3) % (meio - 95 - 204)
                c.create_oval(x - 4, 53, x + 4, 61, fill=cor_serial, outline="")
        elif self.estado_serial == "falha":
            c.create_text((204 + meio - 95) // 2, 57, text="✖", fill="#ff5c6c",
                          font=("Consolas", 20, "bold"))
        if self.estado_link in ("ok", "rodando", "aviso") and fim > ini:
            for i in range(4):
                x = ini + (self.fase + i * (fim - ini) / 4) % (fim - ini)
                c.create_oval(x - 5, 52, x + 5, 62, fill=CIANO, outline="")
        elif self.estado_link == "falha":
            c.create_text((ini + fim) // 2, 57, text="✖", fill="#ff5c6c",
                          font=("Consolas", 24, "bold"))
        self.fase += 7
        self.after(60, self.animar)

    def alternar_monitor(self):
        if self.monitor.is_set():
            self.monitor.clear()
            self.bt_mon.config(text="◉ Telemetria ao vivo")
            return
        p = self.parametros()
        if not p:
            return
        self.monitor = threading.Event()  # evento novo: a thread antiga termina sozinha
        self.monitor.set()
        self.amostras = []
        self.bt_mon.config(text="■ Parar telemetria")
        ligado = self.monitor

        def ciclo():
            while ligado.is_set():
                valor = latencia(p["ip"])
                if ligado.is_set():
                    self.fila.put(("amostra", valor))
                time.sleep(1)
        threading.Thread(target=ciclo, daemon=True).start()

    def amostra(self, valor):
        antes = self.amostras[-1] if self.amostras else 0
        if valor is None and antes is not None:
            self.escrever("ALERTA: sem resposta ao ping")
            self.bell()
        elif valor is not None and antes is None:
            self.escrever("Sinal recuperado")
        self.amostras.append(valor)
        tcp_falhou = self.resultados.get("tcp", ("",))[0] == "falha"
        self.estado_link = "falha" if valor is None else "aviso" if tcp_falhou else "ok"
        g, w = self.grafico, self.grafico.winfo_width()
        g.delete("all")
        for y in range(40, 160, 30):
            g.create_line(0, y, w, y, fill=GRADE)
        bons = [a for a in self.amostras if a is not None]
        topo = max(bons[-60:] + [10])
        passo = w / 60.0
        anterior = None
        for i, a in enumerate(self.amostras[-60:]):
            x = i * passo + passo / 2
            if a is None:
                g.create_line(x, 34, x, 154, fill="#d62839", width=3)
                anterior = None
                continue
            ponto = (x, 150 - 105 * a / topo)
            if anterior:
                g.create_line(*anterior, *ponto, fill=CIANO, width=2)
            g.create_oval(x - 2, ponto[1] - 2, x + 2, ponto[1] + 2, fill=CIANO, outline="")
            anterior = ponto
        perda = 100.0 * (len(self.amostras) - len(bons)) / len(self.amostras)
        txt = "ATUAL %s  " % ("---" if valor is None else "%.0f ms" % valor)
        if bons:
            txt += "MÍN %.0f  MÉD %.0f  MÁX %.0f ms   " % (min(bons), sum(bons) / len(bons), max(bons))
        txt += "PERDA %.1f%%  (%d amostras)" % (perda, len(self.amostras))
        g.create_text(8, 14, anchor="w", text="PING  |  " + txt, fill=FG,
                      font=("Consolas", 9, "bold"))

    # ------------------------------------------------ comunicação com a tela
    def escrever(self, texto):
        self.fila.put(("log", "%s  %s\n" % (time.strftime("%H:%M:%S"), texto)))

    def marcar(self, chave, estado, detalhe):
        self.fila.put(("teste", (chave, estado, detalhe)))

    def _consumir(self):
        while not self.fila.empty():
            tipo, dado = self.fila.get()
            if tipo == "log":
                self.log.insert("end", dado)
                self.log.see("end")
            elif tipo == "teste":
                chave, estado, det = dado
                selo, lbl = self.cartoes[chave]
                selo.config(text=ROTULOS[estado], bg=CORES[estado])
                lbl.config(text=det)
                if estado != "rodando":
                    self.resultados[chave] = (estado, det)
                    self.prog["value"] = len(self.resultados)
                if chave == "serial" and estado in ("ok", "aviso", "falha"):
                    self.estado_serial = estado
                    self.serial_det = det
            elif tipo == "fim":
                estado, texto = dado
                if estado == "rodando":
                    self.estado_link = "rodando"
                else:
                    tcp = self.resultados.get("tcp", ("espera",))[0]
                    netstat = self.resultados.get("netstat", ("espera",))[0]
                    if tcp == "falha":
                        self.estado_link = "falha"
                    elif tcp == "ok":
                        self.estado_link = "ok" if netstat == "ok" else "aviso"
                    else:
                        self.estado_link = estado
                self.veredito.config(text=texto, bg=CORES[estado])
            elif tipo == "amostra":
                self.amostra(dado)
            elif tipo == "placas":
                self.cb["values"] = dado
                if dado and not self.cb.get():
                    self.cb.set("Ethernet" if "Ethernet" in dado else dado[0])
            elif tipo == "erro":
                messagebox.showerror("Erro", dado)
        self.after(100, self._consumir)

    def em_segundo_plano(self, func, *args):
        if self.ocupado:
            messagebox.showinfo("Aguarde", "Há uma tarefa em andamento.")
            return
        self.ocupado = True

        def tarefa():
            try:
                func(*args)
            except Exception as e:  # mostra qualquer falha na tela
                self.escrever("ERRO: %r" % e)
                self.fila.put(("erro", str(e)))
            finally:
                self.ocupado = False
        threading.Thread(target=tarefa, daemon=True).start()

    def atualizar_placas(self):
        threading.Thread(target=lambda: self.fila.put(("placas", placas())), daemon=True).start()

    def parametros(self):
        try:
            p = {k: v.get().strip() for k, v in self.v.items()}
            for k in ("ip", "nb", "masc"):
                ipaddress.IPv4Address(p[k])
            p["porta"], p["qtd"], p["nport_porta"] = (
                int(p["porta"]), int(p["qtd"]), int(p["nport_porta"]))
            if not (0 < p["porta"] < 65536 and 0 < p["qtd"] <= 1000 and
                    1 <= p["nport_porta"] <= 16):
                raise ValueError("porta TCP de 1 a 65535, pings de 1 a 1000 e porta serial do NPort de 1 a 16")
        except ValueError as e:
            messagebox.showerror("Dados inválidos", str(e))
            return None
        p["placa"] = self.cb.get()
        p["senha_console"] = self.senha_console.get()
        return p

    # ------------------------------------------------ testes
    def testar(self):
        p = self.parametros()
        if not p or self.ocupado:
            return
        self.parar.clear()
        self.resultados = {}
        self.estado_serial = "espera"
        self.serial_det = "aguardando teste"
        self.prog["value"] = 0
        self.log.delete("1.0", "end")
        for chave, _ in TESTES:
            self.marcar(chave, "espera", "-")
        self.fila.put(("fim", ("rodando", "Testando...")))
        self.em_segundo_plano(self._sequencia, p)

    def _sequencia(self, p):
        for chave, nome in TESTES:
            if self.parar.is_set():
                self.fila.put(("fim", ("aviso", "Teste interrompido pelo usuário.")))
                return
            self.marcar(chave, "rodando", "executando...")
            self.escrever("--- " + nome)
            try:
                estado, det = getattr(self, "t_" + chave)(p)
            except Exception as e:
                if chave == "serial":
                    estado, det = "aviso", "não foi possível ler os contadores: %s" % e
                else:
                    estado, det = "falha", "erro: %s" % e
            self.escrever("%s: %s" % (estado.upper(), det))
            self.marcar(chave, estado, det)
            self.resultados[chave] = (estado, det)
        self.fila.put(("fim", self.concluir(dict(self.resultados))))

    def concluir(self, r):
        serial = r.get("serial", ("espera", "não executado"))
        if serial[0] == "falha":
            return "falha", "Enlace serial inválido. " + serial[1]
        if serial[0] == "ok" and r["tcp"][0] == "ok" and r["netstat"][0] == "ok":
            return "ok", ("TCP, ADRACS e tráfego serial bidirecional detectados. Confirme o conteúdo "
                          "e o status no ADRACS, comparando com o painel do RCSI.")
        if serial[0] == "ok":
            return "aviso", ("Tráfego serial bidirecional detectado. Conecte o ADRACS, faça login e "
                             "repita o teste para validar o conteúdo recebido.")
        if r["tcp"][0] == "ok" and r["netstat"][0] == "ok":
            if serial[0] == "aviso":
                return "aviso", serial[1]
            return "aviso", "Rede e ADRACS conectados, mas o enlace serial não foi validado."
        if serial[0] == "aviso" and r["tcp"][0] == "ok":
            return "aviso", serial[1]
        if r["tcp"][0] == "ok":
            return "aviso", ("Porta TCP responde. Abra o ADRACS, escolha a seção TCP, faça login "
                             "e rode o teste de novo.")
        if r["ping"][0] != "falha":
            return "falha", ("O equipamento responde, mas a porta TCP não. Confira modo TCP Server, "
                             "número da porta e se há outro cliente conectado.")
        return "falha", ("Sem comunicação. Confira cabo, alimentação, IP do NPort, "
                         "IP do PC/NOTEBOOK e máscara.")

    def t_rede(self, p):
        origem = ip_de_origem(p["ip"])
        if origem and origem != p["ip"]:
            rede = ipaddress.IPv4Network("%s/%s" % (p["ip"], p["masc"]), strict=False)
            dentro = ipaddress.IPv4Address(origem) in rede
            return "ok", "saindo pelo IP %s (%s)" % (
                origem, "mesma rede" if dentro else "outra rede, via gateway")
        c = config_placa(p["placa"]) if p["placa"] else None
        if not c:
            return "aviso", "não foi possível ler a placa selecionada"
        ips = ", ".join(i for i, _ in c["ips"]) or "sem IP"
        rede = ipaddress.IPv4Network("%s/%s" % (p["ip"], p["masc"]), strict=False)
        if any(i == p["ip"] for i, _ in c["ips"]):
            return "falha", "o PC/notebook está usando o mesmo IP do NPort"
        if any(ipaddress.IPv4Address(i) in rede for i, _ in c["ips"]):
            return "ok", "%s: %s (DHCP: %s)" % (c["placa"], ips, "sim" if c["dhcp"] else "não")
        return "aviso", "%s está fora da rede %s. Use 'Aplicar IP de teste'." % (ips, rede)

    def t_ping(self, p):
        ok = feitos = 0
        for n in range(1, p["qtd"] + 1):
            if self.parar.is_set():
                break
            recebeu = ping_uma(p["ip"])
            feitos, ok = n, ok + recebeu
            if n % 10 == 0 or not recebeu:
                self.escrever("ping %d/%d, respostas: %d" % (n, p["qtd"], ok))
            if n >= 5 and ok == 0:
                break
        if not feitos:
            return "aviso", "interrompido antes do primeiro ping"
        perda = 100.0 * (feitos - ok) / feitos
        det = "%d/%d respostas, perda %.0f%%" % (ok, feitos, perda)
        return ("ok" if perda == 0 else "aviso" if ok else "falha"), det

    def t_arp(self, p):
        _, s = rodar(["arp", "-a"])
        for linha in s.splitlines():
            if p["ip"] in linha.split():
                m = re.search(r"([0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2}", linha)
                if m:
                    return "ok", "MAC %s (compare com a etiqueta)" % m.group(0).upper()
        return "aviso", "MAC não encontrado na tabela ARP"

    def t_tcp(self, p):
        if conexoes(p["ip"], p["porta"]):
            return "ok", "porta %d já em uso por uma conexão deste PC/notebook" % p["porta"]
        inicio = time.time()
        aberta, msg = porta_aberta(p["ip"], p["porta"])
        if aberta:
            return "ok", "porta %d aberta (%.0f ms)" % (p["porta"], (time.time() - inicio) * 1000)
        return "falha", "porta %d: %s" % (p["porta"], msg)

    def t_portas(self, p):
        abertas = []
        for porta in (80, 23, 443, 4001, 4002, 950):
            if porta == p["porta"] or self.parar.is_set():
                continue
            aberta, msg = porta_aberta(p["ip"], porta, 1.5)
            self.escrever("porta %d: %s" % (porta, msg))
            if aberta:
                abertas.append(str(porta))
        if abertas:
            return "ok", "abertas: " + ", ".join(abertas)
        return "aviso", "nenhuma das outras portas comuns respondeu (pode ser normal)"

    def t_netstat(self, p):
        linhas = conexoes(p["ip"], p["porta"])
        for linha in linhas:
            self.escrever(linha)
        if linhas:
            pid = linhas[0].split()[-1]
            _, s = rodar(["tasklist", "/FI", "PID eq " + pid, "/FO", "CSV", "/NH"])
            prog = s.split(",")[0].strip().strip('"')
            if prog.lower() in ("adracs.exe", "nav_serv.exe"):
                return "ok", "ESTABELECIDA por %s (PID %s)" % (prog, pid)
            return "aviso", "conexão aberta por outro programa: %s (PID %s)" % (prog, pid)
        return "aviso", "sem conexão ativa. Abra o ADRACS e faça login."

    def t_ini(self, p):
        if not os.path.isfile(p["ini"]):
            return "aviso", "selecione o arquivo Adracs.ini"
        achadas = [(n, s) for n, s in ler_ini(p["ini"]).items()
                   if s.get("tcp_ip_adr") == p["ip"]]
        achadas.sort(key=lambda x: x[0] != SECAO)  # confere primeiro a seção de teste
        if not achadas:
            return "falha", "nenhuma seção com tcp_ip_adr=%s" % p["ip"]
        nome, s = achadas[0]
        erros = []
        if s.get("tcp_ip", "").upper() != "YES":
            erros.append("tcp_ip não é YES")
        if s.get("tcp_ip_port") != str(p["porta"]):
            erros.append("tcp_ip_port difere de %d" % p["porta"])
        if s.get("winsv_path") and not os.path.exists(s["winsv_path"]):
            erros.append("pasta winsv_path não existe")
        if erros:
            return "falha", "[%s]: %s" % (nome, "; ".join(erros))
        return "ok", "seção [%s] correta" % nome

    def t_serial(self, p):
        self.escrever("Lendo contadores do NPort pelo console Telnet, sem enviar dados ao RCSI...")
        primeiro = telnet_ler_contadores(p["ip"], p["nport_porta"], p["senha_console"])
        self.escrever("Amostra 1: Rx=%d, Tx=%d" % (
            primeiro["rx_total"], primeiro["tx_total"]))
        self.escrever("Mantenha o ADRACS logado por 6 segundos...")
        if self.parar.wait(6):
            return "aviso", "teste serial interrompido pelo usuário"
        segundo = telnet_ler_contadores(p["ip"], p["nport_porta"], p["senha_console"])
        self.escrever("Amostra 2: Rx=%d, Tx=%d" % (
            segundo["rx_total"], segundo["tx_total"]))
        return avaliar_serial(primeiro, segundo)

    # ------------------------------------------------ ações
    def escolher_ini(self):
        f = filedialog.askopenfilename(filetypes=[("Adracs.ini", "*.ini"), ("Todos", "*.*")])
        if f:
            self.v["ini"].set(f)

    def criar_secao(self):
        p = self.parametros()
        if not p:
            return
        if not os.path.isfile(p["ini"]):
            messagebox.showwarning("Adracs.ini", "Selecione primeiro o arquivo.")
            return
        if SECAO in ler_ini(p["ini"]):
            messagebox.showinfo("Adracs.ini", "A seção [%s] já existe. Nada foi alterado." % SECAO)
            return
        if not messagebox.askyesno("Confirmar", "Fazer backup e acrescentar a seção ao arquivo?"):
            return
        linhas = ["", "[%s]" % SECAO, "comment=RCSI via NPort", "net_type=localdde",
                  "tcp_ip=YES", "tcp_ip_adr=" + p["ip"], "tcp_ip_port=%d" % p["porta"],
                  "timeout=1000", "com_max_retries_err=15", "winsv_present=yes",
                  "winsv_path=c:\\nav_net\\winsv", ""]
        try:
            copia = p["ini"] + datetime.datetime.now().strftime(".%Y%m%d_%H%M%S.bak")
            shutil.copy2(p["ini"], copia)
            with open(p["ini"], "ab") as f:
                f.write("\r\n".join(linhas).encode("latin-1"))
            self.escrever("Seção criada. Backup: " + copia)
        except OSError as e:
            messagebox.showerror("Erro", "%s\nExecute como administrador." % e)

    def aplicar_ip(self):
        p = self.parametros()
        if not p:
            return
        if not eh_admin():
            messagebox.showwarning("Permissão", "Abra o programa como administrador.")
            return
        if not p["placa"] or p["nb"] == p["ip"]:
            messagebox.showwarning("IP", "Escolha a placa e um IP diferente do NPort.")
            return
        if messagebox.askyesno("Confirmar", "O PC/notebook está ISOLADO da ATN-BR (bancada)?\n\n"
                               "Placa: %s\nNovo IP: %s" % (p["placa"], p["nb"])):
            self.em_segundo_plano(self._aplicar, p)

    def _aplicar(self, p):
        atual = config_placa(p["placa"])
        if not atual:
            raise RuntimeError("Não foi possível ler a configuração atual. Nada foi alterado.")
        ja_tem = any(i == p["nb"] for i, _ in atual["ips"])
        if not ja_tem and ping_uma(p["nb"]):
            raise RuntimeError("O IP %s já responde na rede. Escolha outro." % p["nb"])
        if os.path.exists(BACKUP_REDE):
            with open(BACKUP_REDE, encoding="utf-8") as f:
                salva = json.load(f)["placa"]
            if salva != p["placa"]:
                raise RuntimeError("Restaure a rede da placa %s antes de usar outra." % salva)
        else:  # preserva a configuração original
            with open(BACKUP_REDE, "w", encoding="utf-8") as f:
                json.dump(atual, f)
        cod, s = rodar(["netsh", "interface", "ipv4", "set", "address", "name=" + p["placa"],
                        "static", p["nb"], p["masc"]])
        if cod:
            raise RuntimeError(s)
        self.escrever("IP %s aplicado em %s" % (p["nb"], p["placa"]))

    def restaurar(self):
        if not eh_admin():
            messagebox.showwarning("Permissão", "Abra o programa como administrador.")
        elif not os.path.exists(BACKUP_REDE):
            messagebox.showinfo("Rede", "Não há configuração salva para restaurar.")
        elif messagebox.askyesno("Confirmar", "Restaurar a configuração de rede anterior?"):
            self.em_segundo_plano(self._restaurar)

    def _restaurar(self):
        with open(BACKUP_REDE, encoding="utf-8") as f:
            c = json.load(f)
        base = ["netsh", "interface", "ipv4"]
        nome = "name=" + c["placa"]
        if c["dhcp"] or not c["ips"]:
            comandos = [base + ["set", "address", nome, "dhcp"]]
        else:
            ip, m = c["ips"][0]
            comandos = [base + ["set", "address", nome, "static", ip, m] +
                        ([c["gw"]] if c["gw"] else [])]
            comandos += [base + ["add", "address", nome, i, m2] for i, m2 in c["ips"][1:]]
        for cmd in comandos:
            cod, s = rodar(cmd)
            if cod and not (c["dhcp"] and "DHCP" in s):
                raise RuntimeError(s)
        os.remove(BACKUP_REDE)
        self.escrever("Configuração de rede restaurada.")

    def abrir_web(self):
        p = self.parametros()
        if p:
            webbrowser.open("http://" + p["ip"])

    def salvar(self):
        if not self.resultados:
            messagebox.showinfo("Relatório", "Execute um teste primeiro.")
            return
        nome = "teste_nport_%s.txt" % datetime.datetime.now().strftime("%Y%m%d_%H%M")
        f = filedialog.asksaveasfilename(initialfile=nome, defaultextension=".txt")
        if not f:
            return
        with open(f, "w", encoding="utf-8-sig") as arq:
            arq.write("RELATÓRIO DE TESTE - %s\n" % datetime.datetime.now().strftime("%d/%m/%Y %H:%M"))
            for chave, titulo in TESTES:
                if chave in self.resultados:
                    arq.write("%s: %s - %s\n" % ((titulo,) + (self.resultados[chave][0].upper(),
                                                            self.resultados[chave][1])))
            arq.write("\n%s\n\n%s" % (self.veredito["text"], self.log.get("1.0", "end")))


if __name__ == "__main__":
    App().mainloop()
