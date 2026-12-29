# CURSO-DE-PROGRAMA-O

Repositório de scripts e materiais de apoio do curso.

## Testador NPort

O `testador_nport.py` verifica a comunicação entre PC/NOTEBOOK, NPort e ADRACS/RCSI.

### Funcionalidades

- Testes de IP, ping, ARP, porta TCP, conexão do ADRACS e `Adracs.ini`.
- Tracert interativo.
- Leitura dos contadores seriais Tx/Rx do NPort 5650 pelo console Telnet.
- Comparação de duas amostras para classificar o enlace serial como GO, ATENÇÃO ou NO-GO.

### Uso

Execute no Windows com Python 3.8 ou superior:

```bat
python testador_nport.py
```

Informe a porta serial do NPort (padrão 1) e, se houver, a senha do console Telnet. A senha é enviada em texto claro e não é salva no relatório.

O teste serial lê somente contadores e não envia comandos ao RCSI. GO confirma tráfego bidirecional; a integridade do conteúdo deve ser confirmada no ADRACS, comparando com o painel do RCSI.
