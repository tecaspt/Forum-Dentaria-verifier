# Verificador público do Fórum Dentária

Este repositório contém a parte de verificação do Fórum Dentária, publicada para que qualquer pessoa possa verificar o que é executado ou alojar a sua própria verificação. O fórum e a aplicação de secretária não estão aqui.

Há três formas de verificar: o serviço alojado através da ligação fornecida pelo fórum; o serviço autoalojado no computador do sócio; e o provador incluído na aplicação de secretária, executado como processo separado.

O atestador assina a prova com a nossa chave, que não faz parte deste repositório.

## Preparar o attestor-core

Execute os comandos na raiz desta cópia, com Git e Node.js 22. Tanto o serviço
autoalojado como a compilação do provador usam esta versão modificada do
attestor-core.

```sh
snapshot="$PWD"
git clone https://github.com/reclaimprotocol/attestor-core.git attestor-core
(
  set -e
  cd attestor-core
  git checkout --detach dd43dc882b88dcfe75d27a1c1a991315574823ab
  git -c user.name='Fórum Dentária' -c user.email=verificador@forum-dentaria.invalid am \
    "$snapshot/attestor/attestor-fd-security.patch"
  test "$(git rev-parse 'HEAD^{tree}')" = 0d290be63c85dab5070c79b51d74f3a8de8ea79a
  cp "$snapshot/attestor/attestor-package-lock.fd.json" package-lock.json
  GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.https://github.com/.insteadOf \
    GIT_CONFIG_VALUE_0=ssh://git@github.com/ npm ci --ignore-scripts --no-audit --no-fund
)
```

## Executar o serviço autoalojado

Requer Chromium (por omissão, `/usr/bin/chromium`) e acesso ao atestador indicado
pelo fórum.

```sh
cp service/self-hosted.example.json service/a-minha-config.json
```

Edite `forums` com a origem HTTPS do fórum, `attestorUrl` com o endereço indicado
pelo fórum e `attestorCore` com o caminho absoluto para o checkout preparado
acima. Ajuste `chromium` se necessário. Os campos da política devem coincidir
com a política publicada em `policy/omd-regex.json`.

```sh
node service/server.mjs service/a-minha-config.json
```

Abra `http://127.0.0.1:8443` e cole o código da opção autoalojada no registo do fórum.
Os ficheiros em `service/dev/` são auxiliares para testes com dados fictícios.
O teste de integração completo depende da infraestrutura privada de testes.

## Compilar o provador da aplicação de secretária

O exemplo compila para a própria máquina em Linux (x64 ou ARM64). Use Node.js
22.16.0, Go 1.25.0 e um compilador C com suporte para cgo. Além das dependências
instaladas no attestor-core, o provador precisa de duas bibliotecas nativas e
dos recursos gnark da versão fixada abaixo.

```sh
git clone https://github.com/reclaimprotocol/zk-symmetric-crypto.git zk
mkdir -p gnark-libs
(
  set -e
  cd zk
  git checkout --detach 7e9026fd556fb68e5268e0237b8d3d6c8ea9f4b1
  git apply "$snapshot/attestor/zk-symmetric-crypto-fd-regen.patch"
  cd gnark
  case "$(go env GOARCH)" in
    amd64) arch=x86_64 ;;
    arm64) arch=arm64 ;;
    *) exit 1 ;;
  esac
  CGO_ENABLED=1 go build -trimpath -ldflags '-s -w' -buildmode=c-shared \
    -o "$snapshot/gnark-libs/linux-$arch-libprove.so" libraries/prover/libprove.go
  CGO_ENABLED=1 go build -trimpath -ldflags '-s -w' -buildmode=c-shared \
    -o "$snapshot/gnark-libs/linux-$arch-libverify.so" libraries/verifier/libverify.go
)
npm install --no-save --package-lock=false esbuild@0.25.12
```

Guarde uma configuração como `app-config.local.json`. Exemplo com endereços
fictícios:

```json
{
  "forums": ["https://forum.example"],
  "attestorUrl": "wss://attestor.example/ws",
  "purpose": "fd-enroll-v1",
  "allowedHosts": ["www.omd.pt"]
}
```

```sh
ATTESTOR_CORE="$snapshot/attestor-core" \
  GNARK_LIBS="$snapshot/gnark-libs" \
  ZK_RESOURCES="$snapshot/zk/resources/gnark" \
  FD_APP_CONFIG="$snapshot/app-config.local.json" \
  FD_PROVER_OUT="$snapshot/dist" \
  node prover/build-prover.mjs
```

A compilação verifica os hashes dos recursos gnark e coloca o provador,
os ficheiros necessários à execução e a configuração gerada em `dist/`.
A política incorporada é `policy/omd-regex.json` por omissão.

## Licença

Este repositório é AGPL-3.0-only.

## English

This repository contains the verification part of Fórum Dentária so members can inspect it or self-host verification. The forum itself and the desktop application shell are private. It offers hosted verification, a self-hosted service, and the separate prover process shipped with the desktop app. The attestor signs with our key, which is not included here. Licensed AGPL-3.0-only.
