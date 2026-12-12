# HZ Autenticador

Gerador de códigos de verificação em duas etapas (TOTP/HOTP) que substitui o Google Authenticator.
É um app web instalável (PWA): funciona offline, no celular e no PC, e não envia nada para nenhum servidor.

## Como funciona

- As chaves ficam no navegador (`localStorage`), criptografadas com AES-256-GCM. A chave de criptografia
  é derivada da senha mestra com PBKDF2-SHA256 (600 mil iterações). A senha mestra não pode ser recuperada.
- O app importa a exportação do Google Authenticator (`otpauth-migration://`) pela câmera ou por um print
  do QR, além de QR comum (`otpauth://`), link colado ou chave digitada.
- O backup é o próprio cofre criptografado, salvo em arquivo `.json`. Para abri-lo, é preciso a senha
  mestra que estava em uso quando ele foi feito.
- Ele bloqueia sozinho depois de um tempo sem uso (padrão: 5 minutos).

## Migrando do Google Authenticator

1. Abra o HZ Autenticador e crie a senha mestra.
2. No Google Authenticator: menu ☰ → **Transferir contas** → **Exportar contas** → selecione todas → **Próxima**.
3. No HZ Autenticador: **Escanear com a câmera**. Se o Google mostrar vários QR, escaneie um por um.
   Se o Google estiver no mesmo celular, tire prints e use **Ler de uma imagem**.
4. Confira se os códigos dos dois apps são iguais e entre no MRP usando o código novo.
5. Faça um **backup** e guarde o arquivo fora do aparelho.
6. Só depois disso, apague as contas do Google Authenticator.

## Arquivos

| Arquivo | Função |
|---|---|
| `core.js` | TOTP/HOTP, leitura dos QR e criptografia (sem dependências) |
| `app.js` | Interface |
| `sw.js` | Cache para uso offline (aumente `CACHE` a cada publicação) |
| `vendor/jsQR.js` | Leitor de QR (jsQR 1.4.0, Apache-2.0) para navegadores sem `BarcodeDetector` |

## Desenvolvimento

```sh
npm test                                   # testes do núcleo (vetores das RFC 4226/6238)
python -m http.server 8765 --bind 127.0.0.1
```

A câmera e a criptografia só funcionam em `https://` ou em `localhost`/`127.0.0.1`.
Para usar no celular, publique em um endereço HTTPS (GitHub Pages, por exemplo).
