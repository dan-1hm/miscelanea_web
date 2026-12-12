-- =====================================================================
-- NÓRIA — Migración de Cuentas de Clientes y Membresía (Club NÓRIA)
-- Compatible con MySQL 5.7 / 8.0 (Alwaysdata) y MariaDB (XAMPP local).
-- Script idempotente: puede ejecutarse múltiples veces de forma segura
-- sin duplicar tablas, columnas ni índices, y sin afectar el POS.
--
-- INSTRUCCIONES:
--   - En phpMyAdmin / Alwaysdata: selecciona tu base de datos y ejecuta
--     este archivo directamente en la pestaña SQL.
--   - En MySQL local (XAMPP) por consola: ejecuta antes
--       USE miscelanea_db;
-- =====================================================================

SET NAMES utf8mb4;

-- =====================================================================
-- 1. TABLA DE CLIENTES (REGISTRO, LOGIN Y MEMBRESÍA CLUB NÓRIA)
-- =====================================================================
CREATE TABLE IF NOT EXISTS clientes (
    id_cliente INT AUTO_INCREMENT PRIMARY KEY,
    nombre_completo VARCHAR(120) NOT NULL,
    correo VARCHAR(160) NOT NULL,
    telefono VARCHAR(10) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    puntos INT NOT NULL DEFAULT 0,
    nivel_membresia ENUM('Básico', 'Preferencial', 'VIP') NOT NULL DEFAULT 'Básico',
    correo_verificado TINYINT(1) NOT NULL DEFAULT 1,
    token_verificacion VARCHAR(120) NULL,
    token_verificacion_expira DATETIME NULL,
    activo TINYINT(1) NOT NULL DEFAULT 1,
    creado_en TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actualizado_en TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_clientes_correo (correo),
    KEY idx_clientes_nivel (nivel_membresia),
    KEY idx_clientes_telefono (telefono)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- En caso de que la tabla `clientes` ya existiera previamente sin los campos
-- de membresía o verificación, se agregan de manera segura e idempotente.
SET @col_exists = (
    SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'clientes' AND COLUMN_NAME = 'puntos'
);
SET @sql = IF(@col_exists = 0,
    'ALTER TABLE clientes ADD COLUMN puntos INT NOT NULL DEFAULT 0',
    'SELECT ''Columna clientes.puntos ya existe'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists = (
    SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'clientes' AND COLUMN_NAME = 'nivel_membresia'
);
SET @sql = IF(@col_exists = 0,
    'ALTER TABLE clientes ADD COLUMN nivel_membresia ENUM(''Básico'', ''Preferencial'', ''VIP'') NOT NULL DEFAULT ''Básico''',
    'SELECT ''Columna clientes.nivel_membresia ya existe'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists = (
    SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'clientes' AND COLUMN_NAME = 'correo_verificado'
);
SET @sql = IF(@col_exists = 0,
    'ALTER TABLE clientes ADD COLUMN correo_verificado TINYINT(1) NOT NULL DEFAULT 1',
    'SELECT ''Columna clientes.correo_verificado ya existe'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists = (
    SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'clientes' AND COLUMN_NAME = 'token_verificacion'
);
SET @sql = IF(@col_exists = 0,
    'ALTER TABLE clientes ADD COLUMN token_verificacion VARCHAR(120) NULL',
    'SELECT ''Columna clientes.token_verificacion ya existe'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists = (
    SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'clientes' AND COLUMN_NAME = 'token_verificacion_expira'
);
SET @sql = IF(@col_exists = 0,
    'ALTER TABLE clientes ADD COLUMN token_verificacion_expira DATETIME NULL',
    'SELECT ''Columna clientes.token_verificacion_expira ya existe'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- =====================================================================
-- 2. HISTORIAL DE MOVIMIENTOS DE PUNTOS (CLUB NÓRIA)
-- =====================================================================
CREATE TABLE IF NOT EXISTS movimientos_puntos (
    id_movimiento INT AUTO_INCREMENT PRIMARY KEY,
    id_cliente INT NOT NULL,
    id_venta INT NULL,
    tipo ENUM('acumulacion', 'canje', 'ajuste', 'bono') NOT NULL DEFAULT 'acumulacion',
    puntos INT NOT NULL,
    monto_compra DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    descuento_aplicado DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    descripcion VARCHAR(255) NOT NULL,
    fecha_hora TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_mov_puntos_cliente_fecha (id_cliente, fecha_hora),
    KEY idx_mov_puntos_venta (id_venta),
    CONSTRAINT fk_mov_puntos_cliente
        FOREIGN KEY (id_cliente) REFERENCES clientes(id_cliente)
        ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =====================================================================
-- 3. COLUMNAS DE MEMBRESÍA EN `ventas` (OPCIONALES / CON DEFAULT)
--    No modifican ni rompen las consultas existentes del módulo POS.
-- =====================================================================
SET @col_exists = (
    SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ventas' AND COLUMN_NAME = 'id_cliente'
);
SET @sql = IF(@col_exists = 0,
    'ALTER TABLE ventas ADD COLUMN id_cliente INT NULL',
    'SELECT ''Columna ventas.id_cliente ya existe'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists = (
    SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ventas' AND COLUMN_NAME = 'subtotal_original'
);
SET @sql = IF(@col_exists = 0,
    'ALTER TABLE ventas ADD COLUMN subtotal_original DECIMAL(10,2) NULL',
    'SELECT ''Columna ventas.subtotal_original ya existe'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists = (
    SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ventas' AND COLUMN_NAME = 'descuento_membresia'
);
SET @sql = IF(@col_exists = 0,
    'ALTER TABLE ventas ADD COLUMN descuento_membresia DECIMAL(10,2) NOT NULL DEFAULT 0.00',
    'SELECT ''Columna ventas.descuento_membresia ya existe'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists = (
    SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ventas' AND COLUMN_NAME = 'porcentaje_descuento'
);
SET @sql = IF(@col_exists = 0,
    'ALTER TABLE ventas ADD COLUMN porcentaje_descuento TINYINT UNSIGNED NOT NULL DEFAULT 0',
    'SELECT ''Columna ventas.porcentaje_descuento ya existe'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists = (
    SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ventas' AND COLUMN_NAME = 'puntos_ganados'
);
SET @sql = IF(@col_exists = 0,
    'ALTER TABLE ventas ADD COLUMN puntos_ganados INT NOT NULL DEFAULT 0',
    'SELECT ''Columna ventas.puntos_ganados ya existe'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- Índice en ventas.id_cliente para consultar rápido el historial del cliente
SET @idx_exists = (
    SELECT COUNT(*) FROM INFORMATION_SCHEMA.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ventas' AND INDEX_NAME = 'idx_ventas_id_cliente'
);
SET @sql = IF(@idx_exists = 0,
    'ALTER TABLE ventas ADD INDEX idx_ventas_id_cliente (id_cliente)',
    'SELECT ''Índice idx_ventas_id_cliente ya existe'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
