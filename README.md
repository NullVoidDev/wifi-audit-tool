# Wifi Audit Tool

Ferramenta simples escrita em Python para auditoria de redes Wi-Fi. Este script automatiza o processo de escaneamento, desautenticação (deauth), captura de handshake WPA2 e tentativa de quebra de senha usando dicionário.

> [!WARNING]
> **Aviso Legal**: Esta ferramenta deve ser utilizada **apenas** para fins educacionais e em redes onde você possui permissão explícita para realizar testes de segurança. O uso não autorizado em redes de terceiros é ilegal.

## Funcionalidades

- **Monitor Mode**: Ativa automaticamente o modo monitor na interface wireless.
- **Scan**: Varre redes Wi-Fi disponíveis.
- **Deauth**: Envia pacotes de desautenticação para forçar a reconexão de clientes e capturar o handshake.
- **Capture**: Captura o handshake WPA2.
- **Crack**: Tenta quebrar a senha usando `aircrack-ng` e uma wordlist.

## Pré-requisitos

- Linux (Kali Linux recomendado)
- Python 3
- `scapy`
- `aircrack-ng` (suite)
- Adaptador Wi-Fi com suporte a modo monitor/injection
- Wordlist (ex: `rockyou.txt`)

## Instalação

1. Clone o repositório:
```bash
git clone https://github.com/NullVoidDev/wifi-audit-tool.git
cd wifi-audit-tool
```

2. Instale as dependências Python:
```bash
pip install scapy
```

3. Certifique-se de ter o `aircrack-ng` instalado no sistema:
```bash
sudo apt-get install aircrack-ng
```

4. Coloque sua wordlist (ex: `rockyou.txt`) no diretório do projeto.

## Uso

Execute o script como root:

```bash
sudo python3 wifi_audit.py [interface]
```

Exemplo:
```bash
sudo python3 wifi_audit.py wlan0
```

Se nenhuma interface for especificada, o padrão `wlp63s0` será usado (verifique sua interface com `ip a` ou `iwconfig`).

## Contribuição

Sinta-se à vontade para abrir issues ou enviar pull requests para melhorias.

## Licença

Este projeto está sob a licença MIT.
