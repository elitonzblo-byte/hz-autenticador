# Pendências: HZ Autenticador

Registrado em 12/12/2026. O app está publicado em https://elitonzblo-byte.github.io/hz-autenticador/ (código em `C:\Users\produ\Projects\hz-autenticador`, repositório `elitonzblo-byte/hz-autenticador`).

## 1. PRIORIDADE ALTA: migrar os códigos do Google Authenticator

Até isso ser feito, os códigos do MRP e das outras contas continuam só no Google Authenticator.

1. No celular, abrir o link acima e instalar ("Adicionar à tela inicial" / "Instalar app").
2. Criar a senha mestra e anotá-la em lugar seguro. Ela não pode ser recuperada.
3. No Google Authenticator: ☰ → **Transferir contas** → **Exportar contas** → selecionar todas → **Próxima**.
4. No HZ Autenticador: **Escanear com a câmera**. Se o Google mostrar vários QR, escanear um por um (o app mostra "QR 1 de N"). Se o Google estiver no mesmo celular, tirar prints e usar **Ler de uma imagem**.
5. Conferir se os códigos dos dois apps são iguais e entrar no MRP com o código novo.
6. **Configurações → Fazer backup** e guardar o arquivo fora do celular (Drive, PC).
7. Para ter as contas também no PC: instalar o app pelo Chrome e usar **Restaurar backup**. Os aparelhos não sincronizam sozinhos.
8. Só depois disso apagar as contas do Google Authenticator.

**Ainda não testado na entrega:** a leitura pela câmera de verdade e um QR real do Google. O teste foi feito com um QR gerado no mesmo formato. Se a importação der erro, anotar a mensagem que aparecer. Não enviar o QR a ninguém: ele contém as chaves.

## 2. Manutenção

- A cada mudança publicada, aumentar `CACHE` em `sw.js` e `APP_VERSION` em `app.js`. Sem isso, os aparelhos continuam com a versão antiga em cache.
- Rodar `npm test` antes de publicar.
