-- =====================================================================
-- NÓRIA (miscelanea_db) — Equivalente en MySQL de Disparadores de Esquema
-- Eventos cubiertos: RENAME, TRUNCATE y REVOKE
-- =====================================================================
--
-- JUSTIFICACIÓN TÉCNICA:
-- MySQL no soporta disparadores DDL ni DCL a nivel de esquema
-- (como `CREATE TRIGGER ... ON SCHEMA` para eventos RENAME, TRUNCATE o
-- REVOKE en Oracle/PostgreSQL), ya que la sentencia `CREATE TRIGGER` de
-- MySQL admite únicamente eventos DML (INSERT, UPDATE y DELETE) sobre
-- tablas específicas.
--
-- Para cubrir los mismos objetivos de protección y trazabilidad en
-- `miscelanea_db`, se aplican sus equivalentes nativos en MySQL:
--   1. Control preventivo mediante privilegios mínimos y `REVOKE`:
--      Se restringe al usuario operativo para permitir solo operaciones
--      DML y bloquear `TRUNCATE` (requiere DROP), `RENAME` (requiere
--      ALTER y DROP) y la modificación de permisos (GRANT OPTION).
--   2. Auditoría detectiva mediante `mysql.general_log`:
--      Se registra la actividad SQL en tabla (`log_output = 'TABLE'`)
--      para consultar y evidenciar cualquier intento o ejecución de
--      RENAME, TRUNCATE o REVOKE.
--
-- REQUISITO DE EJECUCIÓN:
-- Ejecutar en MySQL Workbench o phpMyAdmin con una cuenta administrativa
-- (por ejemplo, `root`) con permisos para `SET GLOBAL`, `CREATE USER`,
-- `GRANT`/`REVOKE` y consulta sobre `mysql.general_log`.
-- =====================================================================

SET NAMES utf8mb4;
USE miscelanea_db;

-- =====================================================================
-- 1. ACTIVACIÓN DE AUDITORÍA CON general_log (EN TABLA)
--    Se activa antes de las pruebas para que queden registrados los
--    eventos REVOKE, TRUNCATE y RENAME en `mysql.general_log`.
-- =====================================================================
SET GLOBAL log_output = 'TABLE';
SET GLOBAL general_log = 'ON';

-- =====================================================================
-- 2. CONTROL PREVENTIVO CON PRIVILEGIOS (REVOKE)
--    - `TRUNCATE TABLE` exige privilegio DROP.
--    - `RENAME TABLE` exige privilegios ALTER y DROP.
--    - Modificar o delegar permisos exige GRANT OPTION.
-- =====================================================================

-- Crear usuario restringido para operación diaria del punto de venta
CREATE USER IF NOT EXISTS 'empleado_pos'@'localhost'
    IDENTIFIED BY 'NoriaPos#2026';

-- Otorgar únicamente privilegios DML sobre la base de datos miscelanea_db
GRANT SELECT, INSERT, UPDATE, DELETE
    ON miscelanea_db.*
    TO 'empleado_pos'@'localhost';

-- Revocar explícitamente privilegios DDL/DCL críticos para impedir
-- TRUNCATE, RENAME y cambios de permisos sobre miscelanea_db
REVOKE DROP, ALTER, GRANT OPTION
    ON miscelanea_db.*
    FROM 'empleado_pos'@'localhost';

FLUSH PRIVILEGES;

-- Verificar los privilegios vigentes del usuario restringido
SHOW GRANTS FOR 'empleado_pos'@'localhost';

-- =====================================================================
-- 3. PRUEBA SEGURA DE EVENTOS DDL (TRUNCATE Y RENAME)
--    ADVERTENCIA: Nunca ejecutar TRUNCATE ni RENAME sobre tablas reales
--    de NÓRIA (productos, ventas, categorias, proveedores, etc.).
--    Se usa una tabla temporal de prueba (`prueba_ddl`) como tabla
--    física transitoria (no `TEMPORARY`, ya que MySQL no permite
--    `RENAME TABLE` sobre tablas TEMPORARY) y se elimina al terminar.
-- =====================================================================

-- Limpieza previa por si el script se ejecuta más de una vez
DROP TABLE IF EXISTS prueba_ddl;
DROP TABLE IF EXISTS prueba_ddl_renombrada;

-- Crear tabla de prueba e insertar un registro de ejemplo
CREATE TABLE prueba_ddl (
    id INT AUTO_INCREMENT PRIMARY KEY,
    descripcion VARCHAR(100) NOT NULL,
    creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT INTO prueba_ddl (descripcion)
VALUES ('Registro de prueba para auditoría de eventos DDL');

-- Ejecutar TRUNCATE de forma segura sobre la tabla de prueba
TRUNCATE TABLE prueba_ddl;

-- Ejecutar RENAME de forma segura sobre la tabla de prueba
RENAME TABLE prueba_ddl TO prueba_ddl_renombrada;

-- Eliminar la tabla de prueba al concluir
DROP TABLE IF EXISTS prueba_ddl_renombrada;

-- =====================================================================
-- 4. CONSULTA DE EVIDENCIA DE AUDITORÍA EN mysql.general_log
--    Muestra las sentencias registradas que coinciden con
--    RENAME, TRUNCATE o REVOKE.
-- =====================================================================
SELECT
    event_time,
    user_host,
    command_type,
    CONVERT(argument USING utf8mb4) AS sentencia_sql
FROM mysql.general_log
WHERE command_type = 'Query'
  AND CONVERT(argument USING utf8mb4) REGEXP 'RENAME|TRUNCATE|REVOKE'
  AND CONVERT(argument USING utf8mb4) NOT LIKE '%mysql.general_log%'
ORDER BY event_time DESC
LIMIT 30;

-- =====================================================================
-- 5. APAGAR EL LOG AL TERMINAR LAS PRUEBAS
--    Descomentar y ejecutar cuando concluya la validación para evitar
--    crecimiento innecesario de la tabla `mysql.general_log`.
-- =====================================================================
-- SET GLOBAL general_log = 'OFF';
