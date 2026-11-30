-- =====================================================================
-- NÓRIA — Surtido de Categorías, Proveedores y Productos
-- Seguro para ejecutar en phpMyAdmin (AlwaysData) o MySQL/MariaDB local.
-- Es idempotente: no duplica registros si ya existen.
-- =====================================================================
SET NAMES utf8mb4;

-- 1. NUEVAS CATEGORÍAS (+4 -> 8 categorías en total)
INSERT INTO categorias (nombre, descripcion)
SELECT 'Abarrotes y Despensa', 'Granos, pastas, aceites, conservas y básicos de cocina'
WHERE NOT EXISTS (SELECT 1 FROM categorias WHERE nombre = 'Abarrotes y Despensa');

INSERT INTO categorias (nombre, descripcion)
SELECT 'Panadería y Galletas', 'Pan de caja, pan dulce, galletas y tortillas'
WHERE NOT EXISTS (SELECT 1 FROM categorias WHERE nombre = 'Panadería y Galletas');

INSERT INTO categorias (nombre, descripcion)
SELECT 'Café, Té y Desayuno', 'Café soluble, avena, mermeladas y básicos de mañana'
WHERE NOT EXISTS (SELECT 1 FROM categorias WHERE nombre = 'Café, Té y Desayuno');

INSERT INTO categorias (nombre, descripcion)
SELECT 'Higiene Personal', 'Papel higiénico, pasta dental y cuidado personal diario'
WHERE NOT EXISTS (SELECT 1 FROM categorias WHERE nombre = 'Higiene Personal');

-- 2. NUEVOS PROVEEDORES (+4)
INSERT INTO proveedores (nombre_empresa, nombre_contacto, telefono, dias_visita)
SELECT 'La Costeña', 'Roberto Díaz', '5523456789', 'Martes y Sábado'
WHERE NOT EXISTS (SELECT 1 FROM proveedores WHERE nombre_empresa = 'La Costeña');

INSERT INTO proveedores (nombre_empresa, nombre_contacto, telefono, dias_visita)
SELECT 'Nestlé México', 'Sofía Morales', '5534567890', 'Miércoles y Viernes'
WHERE NOT EXISTS (SELECT 1 FROM proveedores WHERE nombre_empresa = 'Nestlé México');

INSERT INTO proveedores (nombre_empresa, nombre_contacto, telefono, dias_visita)
SELECT 'Distribuidora San Juan', 'Héctor Ruiz', '5545678901', 'Lunes, Miércoles y Viernes'
WHERE NOT EXISTS (SELECT 1 FROM proveedores WHERE nombre_empresa = 'Distribuidora San Juan');

INSERT INTO proveedores (nombre_empresa, nombre_contacto, telefono, dias_visita)
SELECT 'Kimberly-Clark / Procter', 'Patricia Vega', '5556789012', 'Jueves'
WHERE NOT EXISTS (SELECT 1 FROM proveedores WHERE nombre_empresa = 'Kimberly-Clark / Procter');

-- 3. NUEVOS PRODUCTOS (+29)
-- Refrescos y Bebidas
INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75010003', 'Agua Natural Ciel 1L', 'Agua purificada embotellada sin gas',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Refrescos y Bebidas' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Coca-Cola FEMSA' LIMIT 1),
       8.00, 13.00, 48, 10, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75010003' OR nombre = 'Agua Natural Ciel 1L');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75010004', 'Jugo Del Valle Naranja 1L', 'Néctar de naranja en envase Tetra Pak',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Refrescos y Bebidas' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Coca-Cola FEMSA' LIMIT 1),
       19.00, 27.00, 20, 5, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75010004' OR nombre = 'Jugo Del Valle Naranja 1L');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75010005', 'Agua Mineral Peñafiel 600ml', 'Agua mineral natural de manantial',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Refrescos y Bebidas' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Coca-Cola FEMSA' LIMIT 1),
       11.00, 17.00, 26, 6, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75010005' OR nombre = 'Agua Mineral Peñafiel 600ml');

-- Botanas
INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75020003', 'Sabritas Originales 45g', 'Papas fritas clásicas con un toque de sal',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Botanas' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Sabritas - PepsiCo' LIMIT 1),
       11.00, 17.00, 24, 6, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75020003' OR nombre = 'Sabritas Originales 45g');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75020004', 'Cacahuates Japoneses 90g', 'Crujientes cacahuates estilo japonés',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Botanas' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Sabritas - PepsiCo' LIMIT 1),
       9.50, 15.00, 30, 6, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75020004' OR nombre = 'Cacahuates Japoneses 90g');

-- Lácteos y Salchichonería
INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75030002', 'Huevo Blanco San Juan 12 pzas', 'Huevo fresco seleccionado de granja',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Lácteos y Salchichonería' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Distribuidora San Juan' LIMIT 1),
       31.00, 42.00, 18, 5, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75030002' OR nombre = 'Huevo Blanco San Juan 12 pzas');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75030003', 'Queso Oaxaca Fresco 250g', 'Queso de hebra artesanal ideal para quesadillas',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Lácteos y Salchichonería' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Lala' LIMIT 1),
       34.00, 48.00, 12, 4, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75030003' OR nombre = 'Queso Oaxaca Fresco 250g');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75030004', 'Mantequilla Lala con Sal 90g', 'Barra de mantequilla 100% leche de vaca',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Lácteos y Salchichonería' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Lala' LIMIT 1),
       16.50, 24.00, 16, 4, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75030004' OR nombre = 'Mantequilla Lala con Sal 90g');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75030005', 'Jamón de Pavo FUD 250g', 'Rebanado fino, bajo en grasa para sándwiches',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Lácteos y Salchichonería' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Distribuidora San Juan' LIMIT 1),
       29.00, 41.00, 14, 4, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75030005' OR nombre = 'Jamón de Pavo FUD 250g');

-- Limpieza
INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75040002', 'Cloro Cloralex 1L', 'Desinfectante y blanqueador multiusos',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Limpieza' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE LOWER(nombre_empresa) = 'la corona' LIMIT 1),
       13.50, 20.00, 22, 5, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75040002' OR nombre = 'Cloro Cloralex 1L');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75040003', 'Detergente Roma 500g', 'Detergente biodegradable para ropa y trastes',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Limpieza' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE LOWER(nombre_empresa) = 'la corona' LIMIT 1),
       17.00, 25.00, 25, 6, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75040003' OR nombre = 'Detergente Roma 500g');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75040004', 'Lavatrastes Salvo Limón 500ml', 'Fórmula cortagrasa con aroma a limón',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Limpieza' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Kimberly-Clark / Procter' LIMIT 1),
       21.00, 30.00, 18, 5, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75040004' OR nombre = 'Lavatrastes Salvo Limón 500ml');

-- Abarrotes y Despensa
INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75050001', 'Arroz Super Extra 1kg', 'Arroz blanco entero de cocción uniforme',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Abarrotes y Despensa' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'La Costeña' LIMIT 1),
       22.00, 31.00, 28, 6, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75050001' OR nombre = 'Arroz Super Extra 1kg');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75050002', 'Frijol Negro Querétaro 1kg', 'Frijol negro limpio seleccionado para cocer',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Abarrotes y Despensa' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'La Costeña' LIMIT 1),
       28.00, 39.00, 22, 5, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75050002' OR nombre = 'Frijol Negro Querétaro 1kg');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75050003', 'Aceite Vegetal 1-2-3 1L', 'Aceite puro de canola y girasol para cocinar',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Abarrotes y Despensa' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE LOWER(nombre_empresa) = 'la corona' LIMIT 1),
       33.00, 45.00, 19, 5, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75050003' OR nombre = 'Aceite Vegetal 1-2-3 1L');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75050004', 'Pasta Espagueti La Moderna 200g', 'Pasta de sémola de trigo enriquecida',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Abarrotes y Despensa' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'La Costeña' LIMIT 1),
       7.50, 12.00, 35, 8, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75050004' OR nombre = 'Pasta Espagueti La Moderna 200g');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75050005', 'Atún Dolores en Agua 140g', 'Lomo de atún aleta amarilla en agua',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Abarrotes y Despensa' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'La Costeña' LIMIT 1),
       15.50, 23.00, 32, 8, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75050005' OR nombre = 'Atún Dolores en Agua 140g');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75050006', 'Puré de Tomate Cond. 210g', 'Puré de tomate sazonado listo para guisos',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Abarrotes y Despensa' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'La Costeña' LIMIT 1),
       8.00, 13.00, 30, 8, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75050006' OR nombre = 'Puré de Tomate Cond. 210g');

-- Panadería y Galletas
INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75060001', 'Pan Blanco Bimbo Grande', 'Pan de caja suave ideal para sándwiches y tostadas',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Panadería y Galletas' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Grupo Bimbo' LIMIT 1),
       34.00, 46.00, 15, 4, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75060001' OR nombre = 'Pan Blanco Bimbo Grande');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75060002', 'Galletas Marías Gamesa 170g', 'Clásicas galletas doradas para acompañar café o leche',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Panadería y Galletas' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Sabritas - PepsiCo' LIMIT 1),
       12.50, 19.00, 26, 6, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75060002' OR nombre = 'Galletas Marías Gamesa 170g');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75060003', 'Tortillas de Harina Tía Rosa 10p', 'Tortillas suavecitas listas para calentar',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Panadería y Galletas' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Grupo Bimbo' LIMIT 1),
       18.00, 26.00, 20, 5, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75060003' OR nombre = 'Tortillas de Harina Tía Rosa 10p');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75060004', 'Pan Tostado Clásico Bimbo', 'Rebanadas crujientes doradas al horno',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Panadería y Galletas' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Grupo Bimbo' LIMIT 1),
       24.00, 34.00, 14, 4, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75060004' OR nombre = 'Pan Tostado Clásico Bimbo');

-- Café, Té y Desayuno
INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75070001', 'Nescafé Clásico Frasco 120g', 'Café soluble 100% puro de tueste medio',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Café, Té y Desayuno' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Nestlé México' LIMIT 1),
       58.00, 78.00, 12, 4, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75070001' OR nombre = 'Nescafé Clásico Frasco 120g');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75070002', 'Avena en Hojuelas Quaker 400g', 'Avena integral natural ideal para licuados y desayunos',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Café, Té y Desayuno' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Sabritas - PepsiCo' LIMIT 1),
       19.00, 28.00, 20, 5, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75070002' OR nombre = 'Avena en Hojuelas Quaker 400g');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75070003', 'Mermelada de Fresa McCormick 270g', 'Elaborada con fruta seleccionada en frasco de vidrio',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Café, Té y Desayuno' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'La Costeña' LIMIT 1),
       28.00, 39.00, 10, 3, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75070003' OR nombre = 'Mermelada de Fresa McCormick 270g');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75070004', 'Azúcar Estándar Zulka 1kg', 'Azúcar morena natural de caña',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Café, Té y Desayuno' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'La Costeña' LIMIT 1),
       24.00, 34.00, 24, 6, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75070004' OR nombre = 'Azúcar Estándar Zulka 1kg');

-- Higiene Personal
INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75080001', 'Papel Higiénico Pétalo 4 Rollos', 'Hojas dobles ultrasuaves y resistentes',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Higiene Personal' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Kimberly-Clark / Procter' LIMIT 1),
       21.00, 30.00, 25, 6, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75080001' OR nombre = 'Papel Higiénico Pétalo 4 Rollos');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75080002', 'Pasta Dental Colgate 75ml', 'Protección anticaries y aliento fresco',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Higiene Personal' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Kimberly-Clark / Procter' LIMIT 1),
       18.00, 27.00, 19, 5, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75080002' OR nombre = 'Pasta Dental Colgate 75ml');

INSERT INTO productos (codigo_barras, nombre, descripcion, id_categoria, id_proveedor, precio_compra, precio_venta, stock_actual, stock_minimo, activo)
SELECT '75080003', 'Jabón de Tocador Dove 90g', 'Barra con crema humectante para piel suave',
       (SELECT id_categoria FROM categorias WHERE nombre = 'Higiene Personal' LIMIT 1),
       (SELECT id_proveedor FROM proveedores WHERE nombre_empresa = 'Kimberly-Clark / Procter' LIMIT 1),
       15.00, 23.00, 22, 5, 1
WHERE NOT EXISTS (SELECT 1 FROM productos WHERE codigo_barras = '75080003' OR nombre = 'Jabón de Tocador Dove 90g');
