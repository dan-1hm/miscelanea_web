# NÓRIA — Sistema Web de Punto de Venta (POS) y Catálogo Express

Aplicación web para la gestión integral de una miscelánea, con tienda en línea para pedidos express, caja de mostrador con emisión de tickets y panel financiero con analítica en tiempo real.

## Tecnologías
- **Backend:** Python, Flask, PyMySQL, Waitress
- **Base de Datos:** MySQL / MariaDB
- **Frontend:** HTML5, Bootstrap 5, Jinja2, Chart.js

## Módulos principales
- **Catálogo y Canasta Express:** Búsqueda de productos, control de stock y generación de pedidos en línea.
- **Caja POS:** Escaneo/selección rápida, registro de ventas en mostrador y generación automática de tickets imprimibles.
- **Finanzas y Analítica:** Gráficas interactivas (ventas de los últimos 7 días, métodos de pago y Top 5 productos), alertas automáticas de stock bajo y exportación de reportes (ventas e inventario) a CSV compatible con Excel.
- **Administración:** Gestión de inventario, pedidos, empleados y afiliados protegida por sesión.

## Instalación rápida
1. Crear y activar entorno virtual:
   ```bash
   python -m venv venv
   venv\Scripts\activate