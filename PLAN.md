# Plan: perfiles TOML y desbloqueo móvil por red local

Estado: implementación por etapas iniciada. Protocolo: [docs/protocol/PROTOCOL.md](docs/protocol/PROTOCOL.md).

Decisión móvil: Kotlin Multiplatform (KMP) para lógica compartida Android/iOS,
con adaptadores de seguridad nativos. El CLI permanece en Rust y comparte el
contrato del protocolo, no una biblioteca Rust mediante FFI en esta etapa.

## Objetivo

Configurar varias bóvedas KDBX mediante perfiles TOML y permitir que un móvil
previamente emparejado entregue la contraseña al CLI después de una aprobación
biométrica. La comunicación será directa por LAN, sin servidor externo ni Internet.
Se conservarán el desbloqueo manual, `KPENV_PASSWORD`, el archivo de clave y la
YubiKey conectados o disponibles únicamente en el PC.

## Alcance acordado

- Una bóveda por ejecución; múltiples bóvedas registradas en PC y móvil.
- Selección por nombre: `kpenv read --db personal kp://Servidores/Postgres`.
- Perfil predeterminado para ejecutar comandos sin `--db`.
- Desbloqueo móvil opcional, configurado por perfil, con espera predeterminada de
  60 segundos y entrada manual al vencer.
- App móvil en primer plano en la primera versión; Android primero, iOS después.
- Sin sincronización de KDBX, modificación de su formato ni envío de factores
  locales al teléfono. Sin daemon permanente, caché de contraseña o quick unlock.
- Sin desbloqueo remoto por Internet, apertura automática de puertos ni push externo.

## Configuración TOML

Mantener la ubicación actual `~/.config/kpenv/config` y el override `KPENV_CONFIG`.
El nuevo contenido será TOML, con versión explícita de esquema:

```toml
version = 1
default_database = "personal"

[defaults]
unlock = "manual"
mobile_timeout = 60

[databases.personal]
kdbx_path = "~/secrets/personal.kdbx"
key_path = "~/secrets/personal.key"
yubikey_slot = 2
unlock = "mobile-first"
mobile_id = "d3847899-29dd-42ab-891c-c44ae1b05b39"

[databases.trabajo]
kdbx_path = "~/secrets/trabajo.kdbx"
yubikey_slot = 2
yubikey_serial = 12345678
unlock = "mobile-first"
mobile_timeout = 30
mobile_id = "03d26e95-c117-44b3-b2c2-1872d4f16ae4"
```

`[databases.personal]` es una tabla por nombre; `[[personal]]` sería una lista de
tablas y no corresponde al modelo. Las rutas son strings entre comillas.

Reglas:

- `kdbx_path` es obligatorio en cada perfil. Rutas relativas se resuelven respecto
  al directorio del archivo de configuración; conservar expansión inicial de `~/`.
  No interpolar variables de entorno en rutas.
- `key_path`, `yubikey_slot`, `yubikey_serial` y `no_password` son específicos de
  cada perfil; no se heredan de `[defaults]`.
- La ausencia de `yubikey_slot` implica no usar YubiKey; valores válidos: 1 o 2.
  Un serial requiere slot. No incorporar `yubikey = true` porque es insuficiente.
- `unlock`: `manual` o `mobile-first`; predeterminado `manual`.
- `mobile_timeout`: segundos enteros entre 1 y 300; predeterminado 60.
- `no_password = true` omite el factor contraseña y requiere archivo de clave,
  como hoy. Rechazar una política efectiva `mobile-first` en esa combinación.
- `mobile_id`: UUID generado durante el registro móvil; obligatorio para usar
  `mobile-first`. No se deduce del nombre ni del hash completo del KDBX.
- Rechazar campos desconocidos, tipos incorrectos, perfiles inválidos y versiones
  de esquema no soportadas con mensajes que identifiquen el campo afectado.
- No guardar contraseñas, claves privadas ni secretos de emparejamiento en TOML.
  La escritura de configuración será atómica y privada como actualmente.

## CLI y prioridades

```sh
# Seleccionar un perfil.
kpenv read --db personal kp://Servidores/Postgres

# Usar default_database.
kpenv read kp://Servidores/Postgres

# Abrir una ruta sin perfil.
kpenv read --db-path ./otra.kdbx kp://Servidores/Postgres

# Overrides opcionales; no son necesarios en el uso cotidiano.
kpenv read --db personal --unlock manual kp://Servidores/Postgres
```

Selección: `--db` o `--db-path` explícitos, luego `KPENV_DB`, luego
`default_database`. Los dos argumentos explícitos son excluyentes. En el esquema
nuevo `KPENV_DB` selecciona un perfil. Una ruta sin perfil usa desbloqueo manual
por defecto; `mobile-first` requiere una asociación explícita registrada, nunca
una coincidencia aproximada por nombre de archivo.

Prioridad por opción: argumento explícito > variable de entorno > perfil >
`[defaults]` para políticas > valor del programa. Conservar los overrides actuales
`--key-file`, `--file-key`, `KPENV_KEYFILE`, `--yubikey-slot`,
`KPENV_YUBIKEY_SLOT`, `--yubikey-serial`, `KPENV_YUBIKEY_SERIAL` y `--no-password`.
Añadir `--unlock`/`KPENV_UNLOCK` y
`--mobile-timeout`/`KPENV_MOBILE_TIMEOUT`. Los factores adicionales seleccionados
no se omiten ante errores de dispositivo, red o contraseña.

Orden de obtención de contraseña tras validar la configuración efectiva:

1. `no_password`: no adquirir contraseña ni contactar al móvil.
2. `KPENV_PASSWORD` presente: usarlo directamente, incluso vacío, como hoy.
3. Política `manual`: pedir contraseña sin eco dentro del worker.
4. Política `mobile-first`: iniciar la solicitud y esperar hasta el límite.
5. Al vencer o no disponer del móvil: invalidar la solicitud, cerrar el receptor
   y pedir contraseña manual. Sin terminal disponible: error claro, sin bloqueo.

Un rechazo explícito en el móvil cancela el comando. Un error de identidad,
integridad o protocolo aborta el flujo; no se trata como una simple ausencia de
móvil. Una contraseña entregada pero incorrecta permite un intento manual en una
terminal, sin probar otras credenciales automáticamente. El fallo genérico de
apertura KDBX no debe atribuirse con certeza a la contraseña: también pueden
fallar los otros factores o el archivo. Respetar la cancelación del usuario.

## Migración del comportamiento actual

Actualmente `--db` y `KPENV_DB` reciben rutas y `config set-db` escribe una línea
`db = ...`. El nuevo significado es incompatible y necesita migración explícita.

- Añadir un comando de migración que convierta `db = ...` en un perfil nombrado
  y lo seleccione por defecto, con copia de respaldo privada y reemplazo atómico.
- Detectar el formato heredado, explicarlo y ofrecer instrucciones de migración;
  nunca reinterpretarlo silenciosamente ni descartar campos desconocidos.
- Actualizar `config set-db` y `config show` para perfiles; añadir operaciones de
  alta, edición y listado con semántica documentada antes de implementarlas.
- Documentar que las rutas de scripts pasan a `--db-path`; para entorno, resolver
  el caso heredado con un override dedicado `KPENV_DB_PATH`, excluyente con
  `KPENV_DB` cuando ninguno haya sido desplazado por selección explícita.
- Un nombre de perfil desconocido siempre es un error, nunca una ruta implícita.
- La migración no inventa factores que no estén declarados ni guarda contraseñas.

## Identidad de bóvedas y múltiples contraseñas

El registro de credenciales en el móvil se indexará por identidad criptográfica
del PC + `mobile_id`. El alias del perfil es informativo y puede cambiar.

- Registrar explícitamente la asociación entre perfil y credencial del móvil.
- Generar UUID aleatorio por bóveda registrada, sin tocar el KDBX.
- No usar el hash completo del archivo: cambia al guardar la base.
- Mover o renombrar el mismo archivo permite conservar la asociación mediante
  actualización explícita de configuración. Una bóveda diferente requiere nuevo
  registro; el UUID no demuestra por sí mismo que un archivo sea el original.
- Un cambio de contraseña exige actualizar la credencial móvil. La rotación de
  factores locales se gestiona en PC y queda fuera de la app móvil.
- Varias solicitudes simultáneas se distinguen por sesión, PC y bóveda. La app
  muestra y aprueba cada solicitud individualmente; no hay aprobación global.
- No enviar a un dispositivo desconocido ni probar todas las contraseñas.

## Emparejamiento y almacenamiento

1. El PC inicia una sesión temporal de emparejamiento y muestra un QR con versión
   de protocolo, dirección LAN, identidad del PC y secreto aleatorio de un solo uso.
2. La app escanea el QR y establece un canal autenticado usando un protocolo y
   bibliotecas establecidos. El QR vence y no contiene la contraseña del KDBX.
3. Ambos confirman la vinculación, verificando la identidad del otro mediante el
   intercambio autenticado. Registrar nombres visibles y claves públicas.
4. El usuario registra la contraseña en la app y la asocia al `mobile_id`.
5. Persistir confianza solo tras completar correctamente el emparejamiento.

La selección concreta del protocolo de bootstrap se validará en el prototipo;
no inventar un protocolo criptográfico propio. Para sesiones posteriores se
propone TLS con autenticación mutua y confianza fijada a identidades emparejadas,
sin depender de una CA pública ni aceptar cualquier certificado autofirmado.

Android: contraseña cifrada con clave de Android Keystore y autenticación
biométrica fuerte vinculada a cada operación mediante `BiometricPrompt` y
`CryptoObject`. Verificar capacidades reales y respaldado por hardware cuando
esté disponible. No basta un diálogo biométrico seguido de lectura sin protección.

iOS: Keychain con acceso biométrico y almacenamiento ligado al dispositivo;
definir política de invalidación al cambiar la biometría. No habilitar copia o
sincronización de credenciales de forma implícita. No sustituir biometría por PIN
silenciosamente. Si el secreto queda inaccesible, volver a registrarlo usando la
contraseña original y conservar el acceso manual en PC.

La identidad privada del PC requiere almacenamiento protegido, distinto del TOML.
Evaluar almacenes del sistema operativo; documentar que una identidad software
con permisos de archivo no ofrece las mismas garantías que una clave de hardware.
Permitir listar y revocar emparejamientos en ambos extremos. La revocación local
no borra secretos en un dispositivo perdido; el PC debe rechazar su identidad.

## Flujo de desbloqueo y transporte LAN

1. El padre resuelve el perfil y envía opciones no secretas al worker.
2. El worker aplica las protecciones actuales antes de adquirir credenciales.
3. Abre un receptor temporal en una interfaz LAN seleccionada, genera sesión y
   vencimiento y publica los datos de conexión por un canal de control no secreto.
4. La app abierta conecta y ambos verifican las identidades emparejadas.
5. El móvil muestra PC y bóveda de la solicitud autenticada. Tras biometría,
   recupera la contraseña y la entrega vinculada a la sesión vigente.
6. El worker acepta una sola respuesta válida, cierra el receptor y combina la
   contraseña con el archivo de clave y la YubiKey locales, cuando corresponda.
7. Abre el KDBX, devuelve únicamente los valores solicitados y termina.

La espera de 60 segundos se mide desde que el receptor está listo con reloj
monotónico; conexiones parciales o fallidas no reinician el plazo. Limitar tamaño
de mensajes, conexiones, concurrencia e intentos; autenticar antes de exponer
metadatos de bóveda. Rechazar mensajes repetidos, sesiones vencidas, versiones
incompatibles y respuestas pertenecientes a otra bóveda o solicitud.

Primero usar QR por sesión con dirección/puerto para evitar depender de discovery.
Después añadir mDNS/Bonjour como comodidad, sin tratar sus anuncios como prueba
de identidad. El QR habitual no reemplaza la verificación del emparejamiento.

Escuchar solo en la interfaz LAN elegida, rechazar interfaces públicas/túneles
por política y no configurar router, UPnP ni relay. Direcciones privadas y una
misma subred no prueban proximidad física: VPN, puentes y rutas pueden extender
la red. La garantía debe describirse como conexión LAN restringida según política,
con autenticación mutua, sin prometer una prueba absoluta de proximidad.

Prever redes con aislamiento de clientes, firewall y permisos locales en macOS,
Windows, Android e iOS. El CLI no solicitará privilegios de administrador ni
modificará automáticamente reglas de firewall. La app estará en primer plano;
no prometer recepción inmediata con la app suspendida o cerrada.

## Integración en el repositorio

- `src/config.rs`: esquema TOML tipado, validación, selección y migración.
- `src/main.rs`: selección de perfil/ruta, overrides y comandos de administración.
- `src/worker.rs`: adquisición por política y ciclo de vida de espera/cancelación.
- Nuevo módulo de transporte: sesión autenticada, emparejamiento y límites.
- `src/resolver.rs`: conservar `open_with_factors`; no requiere cambiar KDBX.
- `src/hardening/`: conservar protecciones y comprobar su compatibilidad con red
  y acceso a identidades; no rebajarlas para permitir conexiones.
- App compañera: almacenamiento seguro, emparejamiento y aprobación por solicitud.
- `README.md`: configuración, migración, recuperación y límites de seguridad.

El protocolo interno actual usa stdout para frames del worker. QR y mensajes de
usuario no deben mezclarse con esos frames ni con stdout de `read`/`inject`.
Diseñar un evento de control tipado para que el padre muestre datos no secretos
por stderr. La contraseña móvil nunca atraviesa el padre ni su IPC: llega por
red directamente al worker. Revisar que el padre pueda procesar estos eventos,
cancelar y recoger el worker sin deadlocks.

## Seguridad y límites

- La biometría autoriza acceso a una contraseña recuperable; no genera la clave
  KDBX ni convierte este mecanismo en una passkey estándar.
- La contraseña aparecerá brevemente en memoria del móvil y del worker. Usar
  buffers borrables donde sea posible; no prometer borrado total de copias en OS,
  TLS, runtime móvil o bibliotecas. No usar argumentos, entorno, logs o disco para
  transportar la contraseña móvil.
- Conservar la exclusión de `KPENV_PASSWORD` del entorno del proceso ejecutado.
- Sin fallback que omita factores, acepte identidades desconocidas o debilite TLS.
- Un PC comprometido puede capturar la contraseña recibida; las protecciones
  actuales no eliminan ese riesgo. La app autoriza entregar al PC emparejado, no
  demuestra que el ejecutable o comando del PC sea íntegro.
- Emparejamiento, rechazo, vencimiento y cancelación deben cerrar conexiones y
  liberar recursos. No conservar un puerto abierto después de la solicitud.

## Avance verificado — 2026-12-03

- [x] Etapa 1: perfiles TOML, selección nombre/ruta, precedencias y migración con
  respaldo privado. Factores locales por perfil y overrides conservados.
- [x] Etapa 2: framing/JSON estricto en Rust y KMP, fixtures compartidas, IDs,
  límites, validación y lógica de sesiones de un solo uso.
- [x] Etapa 3: TLS 1.3 mutuo con identidades EC P-256, pinning SPKI, QR temporal,
  confirmación local, persistencia de confianza y revocación. Detección automática
  de IP LAN cuando no hay una dirección explícita; ambigüedad exige selección.
- [x] Etapa 4: app Android con escáner QR, listado/eliminación de PC y bóvedas,
  registro de contraseñas protegidas y aprobación biométrica por operación.
- [x] Etapa 5: entrega directa al worker, 60 segundos por defecto, fallback manual,
  rechazo explícito y error sin terminal. No se omiten factores locales.
- [x] Prueba Android/CLI con UI real en emulador: dos contraseñas KDBX diferentes;
  una bóveda exige archivo de clave local; timeout/manual, cierre de puerto,
  rechazo y credencial no disponible.
- [x] Tests Rust, fixtures KMP y compilación Android. Ver informes y comandos en
  `mobile/README.md`; estos resultados no equivalen a validación física.
- [ ] Validación física Android y YubiKey USB, cambio de biometría, auditoría
  ampliada, ejecución nativa Windows/Linux e iOS.
- [x] Descubrimiento mDNS/DNS-SD en primer plano: anuncio temporal por worker,
  lista de solicitudes Android, filtros por PC emparejado y teléfono destinatario,
  retiro al conectar/vencer y detención al salir de la app. QR/SVG como alternativa.
- [ ] Validación conjunta de descubrimiento en teléfono físico y red del usuario.
- [ ] UI iOS y adaptadores Keychain/LocalAuthentication.

La identidad privada del PC es un archivo protegido por permisos, no una clave
hardware ni una integración con Keychain. La implementación se entrega como
preview; las garantías y límites están en `docs/MOBILE.md`.

## Arquitectura KMP

- `mobile/shared/commonMain`: contratos de protocolo, validación, estados,
  vencimientos y asociación de credenciales; sin APIs Android ni secretos en UI.
- `mobile/shared/commonTest`: reglas de sesión y compatibilidad de mensajes.
- Android: Kotlin nativo, Jetpack Compose, Android Keystore y BiometricPrompt
  CryptoObject; no WebView. Contraseñas de prueba primero.
- iOS: consumidor del módulo KMP, UI SwiftUI y adaptador Keychain/
  LocalAuthentication. No asumir que compilar Android valida iOS.
- TLS y claves de identidad: adaptadores específicos; validar ambos proveedores
  antes de cerrar el perfil criptográfico. No cifrado de red casero.
- Las contraseñas almacenadas en Android no se incluyen en backup; cambios de
  biometría invalidan la clave. La recuperación es registrar de nuevo la contraseña.

## Etapas de trabajo y puertas de salida

1. **Contrato y base Android/KMP (completada como base):** documento del protocolo, módulo
   compartido con tests de sesión, app Android compilable, registro local de varias
   credenciales de prueba protegido por huella. Sin transporte LAN provisional.
   Probar arranque, cancelación y almacenamiento en emulador; registrar límites.
2. **TOML y selección de perfiles:** implementar el modelo descrito en este plan
   y conservar los factores locales, con migración explícita.
3. **Transporte autenticado:** prototipo PC/Android con secretos ficticios,
   certificados mutuos, QR de emparejamiento, límites y revocación. Validar también
   una prueba de concepto de identidad/TLS en iOS antes de congelar el protocolo.
4. **Integración worker/móvil:** conectar la app a solicitudes reales, seleccionar
   por PC + UUID, aprobar y entregar directamente al worker; fallback sin carreras.
5. **iOS y endurecimiento:** consumidor KMP y seguridad nativa, pruebas físicas
   Android/iOS, USB local, auditoría de errores/logs, permisos y recuperación.
6. **Discovery:** añadir mDNS únicamente tras validar los flujos anteriores.

La prueba de integración Android/CLI supera el transporte mutuamente autenticado
y usa credenciales ficticias. La validación física y la revisión de seguridad
ampliada siguen siendo puertas de salida para uso de producción.

## Desglose funcional

1. **Perfiles TOML:** parser, precedencias, selección por nombre/ruta, migración y
   documentación. Debe funcionar completamente con los métodos locales actuales.
2. **Prototipo de red:** worker y cliente de prueba con contraseña ficticia,
   bootstrap autenticado, TLS mutuo, QR, plazos y cancelación. Validar librerías,
   almacenamiento de identidad y permisos en los sistemas soportados.
3. **Android:** app mínima en primer plano con Keystore, huella por operación,
   varias bóvedas y revocación. Probar con dispositivos físicos.
4. **Integración completa:** política `mobile-first`, eventos de control, fallback
   manual, concurrencia y combinaciones con archivo de clave/YubiKey locales.
5. **iOS:** Keychain, Face ID, permisos LAN y validación en dispositivo físico.
6. **Comodidades posteriores:** descubrimiento mDNS y mejoras de administración,
   conservando el mismo modelo de confianza. Sin ampliar a varias bóvedas por
   comando ni ejecución permanente en segundo plano dentro de este alcance.

## Validación y aceptación

- Perfiles: dos KDBX con contraseñas diferentes, perfil por defecto, nombres
  desconocidos, rutas con espacios, migración, esquema inválido y precedencias.
- Factores: contraseña manual/entorno/móvil, archivo sin contraseña, contraseña
  más archivo, contraseña más YubiKey y los tres factores. Hardware real para USB.
- Móvil: aprobación, rechazo, biometría cancelada/no disponible, cambio de
  biometría, credencial ausente o desactualizada y pérdida del teléfono.
- Protocolo: dispositivo no emparejado o revocado, sustitución de identidad,
  replay, sesión/bóveda equivocada, frames excesivos y conexiones incompletas.
- Ciclo de vida: plazo real, caída de red/app, respuesta tardía tras fallback,
  múltiples procesos, interrupción por señal, cierre del puerto y recolección del
  worker. Sin terminal no debe quedar esperando un prompt inaccesible.
- Privacidad: contraseña ausente de argumentos, entorno, IPC padre-worker, TOML,
  stdout de control, errores y registros; no registrar credenciales de pruebas.
- Mantener tests existentes y ejecutar formato, tests y Clippy con lockfile.
  Separar pruebas automatizadas de verificación física por plataforma; no dar
  por validada biometría o YubiKey únicamente mediante mocks.

La funcionalidad se considera lista cuando dos perfiles independientes pueden
desbloquearse por móvil en LAN, cada uno recibe su contraseña correcta, los
factores locales siguen siendo obligatorios y el acceso manual permanece
disponible al no contar con el móvil. La disponibilidad de iOS requiere su propia
validación física; no se deduce del resultado en Android.

## Referencias técnicas

- [Android: autenticación biométrica y operaciones criptográficas](https://developer.android.com/identity/sign-in/biometric-auth)
- [Apple: acceso a Keychain con Face ID o Touch ID](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [Apple: privacidad de red local](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy)
- [Apple: ejecución en segundo plano](https://developer.apple.com/documentation/uikit/about-the-background-execution-sequence)

Estas APIs respaldan la viabilidad del enfoque; el protocolo, bibliotecas y
compatibilidad mínima se cerrarán mediante el prototipo antes de implementar el
flujo con credenciales reales.
