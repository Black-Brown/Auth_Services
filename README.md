# Auth Services

API REST de autenticación y gestión de perfiles escrita en Rust. Usa Axum y Tokio para servir las peticiones, SQLx con SQLite para la persistencia, Argon2 para las contraseñas y JWT para autenticar las rutas de perfil.

## Ejecutar en local

Necesitas Rust con soporte para la edición 2024 y Cargo. Desde la raíz del proyecto, configura estas variables en `.env` o en el entorno:

```dotenv
DATABASE_URL=sqlite://auth_services_local.db?mode=rwc
JWT_SECRET=reemplaza-este-valor-por-un-secreto-aleatorio
```

La URL del ejemplo permite crear una base local nueva. El servicio aplica las migraciones de `migrations/` al arrancar. El archivo `docker-compose.yml` define un servicio PostgreSQL independiente. Para ejecutar la API actual basta con SQLite.

```powershell
cargo run
```

El servidor escucha en el puerto 8080. Para comprobar que responde, ejecuta:

```powershell
curl.exe http://localhost:8080/
```

La respuesta esperada es `Auth Services`.

## API

Envía los cuerpos como JSON con `Content-Type: application/json`. En las rutas de perfil, incluye `Authorization: Bearer <token>` con el JWT devuelto por el inicio de sesión.

| Método | Ruta | Entrada o propósito |
| --- | --- | --- |
| GET | `/` | Comprueba que la API responde. |
| POST | `/api/auth/register` | Recibe `username`, `email` y `password`. |
| POST | `/api/auth/login` | Recibe `email` y `password`. Devuelve un JWT en `token`. |
| POST | `/api/auth/forgot-password` | Recibe `email` e inicia la recuperación. |
| POST | `/api/auth/reset-password` | Recibe el `token` de recuperación y `new_password`. |
| GET | `/api/users/me` | Consulta el perfil de la sesión. |
| PUT | `/api/users/me` | Actualiza `username`, `email` o ambos. |

Para probar la recuperación, solicita el restablecimiento con el correo de una cuenta registrada. La implementación actual imprime el enlace de recuperación en la consola del servidor. Copia el valor de `token` del enlace y envíalo como JSON a `POST /api/auth/reset-password` junto con la contraseña nueva. Los tokens de recuperación caducan y son de un solo uso.

## Estructura

- `src/main.rs` configura el servidor, las rutas y las migraciones.
- `src/handlers/` implementa las operaciones HTTP.
- `src/auth/` agrupa el hash de contraseñas, los JWT y los tokens de recuperación.
- `src/extrator/` extrae y valida la autenticación en las rutas protegidas.
- `src/models/` define los modelos y cuerpos JSON.
- `src/database/` configura el pool de conexiones SQLite.
- `migrations/` contiene el esquema de la base de datos y sus cambios.
- `collections/` contiene ejemplos de peticiones HTTP, incluida la ruta de prueba `POST /api/test-password`.
