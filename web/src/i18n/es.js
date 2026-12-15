export default {
  nav: {
    overview: "Resumen",
    queries: "Consultas",
    routing: "Desvío",
    detector: "Detector",
    backup: "Copia",
    config: "Configuración",
    theme: "Tema",
    themes: { light: "Claro", dark: "Oscuro", auto: "Sistema" },
    language: "Idioma",
    menu: "Menú",
    logout: "Cerrar la sesión de {user}"
  },
  login: {
    username: "Usuario",
    password: "Contraseña",
    submit: "Entrar",
    wrong: "Usuario o contraseña incorrectos."
  },
  common: {
    refresh: "Actualizar",
    nothing: "Nada todavía",
    ago: "hace {time}",
    live: "En vivo",
    paused: "En pausa",
    rerouting_off: "El desvío está desactivado"
  },
  overview: {
    title: "Resumen",
    subtitle: "Cómo ha respondido dienes y qué ha desviado.",
    updated_every: "Se actualiza cada {secs} s.",
    ranges: { "1h": "1 hora", "24h": "24 horas", "7d": "7 días", "30d": "30 días" },
    load_error: "No se pueden cargar las estadísticas",
    status: {
      proxy: "Proxy",
      feed: "Feed de IPs bloqueadas",
      query_log: "Registro de consultas",
      uptime: "En marcha",
      upstreams: "Upstreams",
      rerouting_off: "Desvío desactivado",
      checking: "Comprobando",
      healthy: "Funciona",
      unhealthy: "No funciona: desvío en pausa",
      block_active: "Bloqueo activo",
      no_block: "Sin bloqueo",
      unavailable: "No disponible",
      not_configured: "Sin configurar",
      on: "Activado",
      off: "Desactivado"
    },
    kpi: {
      queries: "Consultas",
      queries_caption: "{n} por minuto",
      queries_help: "Consultas DNS respondidas en el periodo elegido.",
      cache: "Aciertos de caché",
      cache_caption: "{n} respondidas desde la caché",
      cache_help: "Parte de las consultas respondidas desde la caché de dienes, el camino más rápido.",
      latency: "Latencia media",
      latency_caption: "p95 {value}",
      latency_help:
        "Tiempo desde que llega una consulta hasta que sale su respuesta, dentro de dienes. El p95 se estima a partir de los intervalos del histograma.",
      changed: "Respuestas cambiadas",
      changed_caption: "{rerouted} desviadas · {substituted} sustituidas · {filtered} filtradas",
      changed_help:
        "Respuestas que la política reescribió porque había direcciones bloqueadas: desviadas al proxy, sustituidas o filtradas.",
      tunnels: "Túneles",
      tunnels_caption: "{rejected} rechazadas · {open} abiertos ahora",
      tunnels_help: "Conexiones a dominios desviados que el forwarder llevó a través del proxy.",
      traffic: "Tráfico por el proxy",
      traffic_help: "Bytes que llevaron los túneles en el periodo, también los que siguen abiertos.",
      probes: "Sondas",
      probes_caption: "{blocked} bloqueadas · {reachable} alcanzables · {down} caídas",
      probes_help: "Pruebas de conexión TCP a direcciones candidatas, por veredicto.",
      failures: "Fallos de upstream",
      failures_caption: "{stale} servidas caducadas · {failed} fallidas",
      failures_help: "Consultas que ningún upstream DoH pudo responder."
    },
    charts: {
      paths: "Consultas por camino",
      decisions: "Respuestas cambiadas por la política",
      latency: "Latencia",
      mean: "Media",
      traffic: "Tráfico por el proxy",
      other: "Otros"
    },
    tops_off_title: "Las listas de más consultados están desactivadas",
    tops_off:
      "Las listas de dominios y clientes más frecuentes necesitan el registro de consultas, desactivado por defecto porque las consultas DNS son privadas. Actívalo con <code>query_log = true</code> en la sección <code>[web]</code>.",
    tops_window: "Los rankings abarcan solo los últimos {time}: guardan como mucho 24 h.",
    top_domains: "Dominios más consultados",
    top_changed: "Dominios más cambiados",
    top_clients: "Clientes más activos",
    record_types: "Tipos de registro"
  },
  queries: {
    title: "Consultas",
    subtitle: "Cada consulta respondida, de la más reciente a la más antigua. Despliega una fila para ver el camino que siguió dentro de dienes.",
    off_title: "El registro de consultas está desactivado",
    off: "dienes no guarda las consultas DNS salvo que se le pida, porque son privadas. Actívalo con <code>query_log = true</code> en la sección <code>[web]</code>; se guardan en memoria las últimas <code>query_log_capacity</code> consultas o, con <code>[storage]</code>, en la base de datos durante <code>retention</code>.",
    load_error: "No se pueden cargar las consultas",
    search: "Dominio o cliente",
    decision: "Decisión",
    path: "Camino",
    type: "Tipo",
    count: "{n} consultas",
    columns: {
      time: "Hora",
      client: "Cliente",
      name: "Nombre",
      type: "Tipo",
      path: "Camino",
      decision: "Decisión",
      answer: "Respuesta",
      elapsed: "Tiempo"
    },
    no_records: "sin registros"
  },
  flow: {
    received: "Recibida por {transport} desde {client}.",
    unparsed: "(consulta ilegible)",
    local_title: "Respondida por el propio dienes",
    local: "Consulta mal formada, opcode no soportado o el canario de DoH de Firefox: no hay nada que resolver.",
    cache_title: "Acierto de caché",
    cache:
      "La respuesta estaba en la caché de dienes: se sirvió al momento, con el TTL que le quedaba. La decisión de la política de abajo se tomó cuando se guardó.",
    miss_title: "Fallo de caché",
    miss: "No estaba en caché, o había caducado.",
    upstream_title: "Resuelta por {upstream}",
    upstream: "Por DoH, en carrera contra todos los upstreams; este respondió primero.",
    kept_title: "Respuesta del upstream reutilizada",
    kept: "La respuesta del upstream se guarda durante su TTL real, así que la política se volvió a aplicar sobre ella sin preguntar a ningún upstream.",
    stale_title: "Los upstreams fallaron",
    stale: "Ningún upstream respondió a tiempo: se sirvió la última respuesta conocida con un TTL corto (serve-stale, RFC 8767).",
    failed_title: "Los upstreams fallaron",
    failed: "Ningún upstream respondió y no había respuesta anterior: SERVFAIL.",
    policy_title: "Política: {decision}",
    cause: "Decidido por {cause}.",
    configured:
      "El nombre (o un destino CNAME) está entre los dominios configurados, así que sus direcciones siempre se comprueban, o se desvía siempre si así se marcó.",
    ttl_cap: "TTL limitado a {ttl} s para que la decisión se revise pronto.",
    answered_title: "Respondida {rcode}",
    served: "Servido: {answer}.",
    no_a: "sin registros A",
    rerouted:
      " Las conexiones a este nombre llegan ahora al forwarder de dienes, que las lleva por el proxy (ver Desvío).",
    in_dienes: "{time} en dienes"
  },
  routing: {
    title: "Desvío",
    subtitle: "Dominios respondidos con la dirección de dienes, y las conexiones que su forwarder llevó por el proxy.",
    load_error: "No se pueden cargar las rutas",
    off: "Configura <code>answer_ip</code> en <code>[reroute]</code> y <code>address</code> en <code>[proxy]</code> para desviar los dominios bloqueados.",
    routes: "Tabla de rutas",
    domain: "Dominio",
    routes_help:
      "El forwarder solo acepta estos nombres, y se conecta a sus direcciones reales a través del proxy. Una ruta dura un tiempo después de la última respuesta desviada, porque los clientes guardan las respuestas en caché.",
    open: "Túneles abiertos",
    recent: "Conexiones recientes",
    columns: {
      domain: "Dominio",
      addresses: "Direcciones reales",
      expires: "Caduca en",
      started: "Inicio",
      client: "Cliente",
      protocol: "Protocolo",
      target: "Destino",
      open_for: "Abierto desde hace",
      result: "Resultado",
      traffic: "Tráfico"
    },
    closed_after: "Cerrada tras {time}"
  },
  detector: {
    title: "Detector",
    subtitle: "Lo que dienes sabe de las direcciones bloqueadas: feeds de bloqueos, el proxy y los veredictos de las sondas en caché.",
    load_error: "No se puede cargar el estado del detector",
    off: "No se sondea nada mientras <code>answer_ip</code> no esté configurado en <code>[reroute]</code>.",
    proxy: "Proxy",
    proxy_help: "Estado del proxy CONNECT, comprobado periódicamente. Mientras falla, no se desvía nada.",
    checking: "Comprobando",
    healthy: "Funciona",
    unhealthy: "No funciona",
    cached: "veredictos en caché",
    blocked: "Direcciones bloqueadas",
    blocked_help:
      "Direcciones inalcanzables desde la conexión del ISP pero alcanzables a través del proxy, o inalcanzables mientras el proxy no puede confirmarlo.",
    reachable: "Direcciones alcanzables",
    reachable_help: "Direcciones candidatas que aceptaron una conexión TCP directa.",
    down: "Direcciones caídas",
    down_help:
      "Inalcanzables directamente y a través del proxy: el propio servidor está caído, así que desviar no ayudaría.",
    feeds: "Feeds de bloqueos",
    no_feeds: "No hay ningún feed configurado",
    verdicts: "Veredictos de las sondas",
    all: "Todos",
    address: "Dirección",
    columns: {
      list: "Lista",
      type: "Tipo",
      state: "Estado",
      entries: "Entradas",
      fetched: "Descargada",
      error: "Último error",
      address: "Dirección",
      verdict: "Veredicto",
      probed: "Sondeada",
      expires: "Caduca en"
    },
    ips: "IPs",
    domains: "Dominios",
    up_to_date: "Al día",
    never: "Nunca descargada",
    out_of_date: "Desactualizada",
    verdict: { blocked: "Bloqueada", reachable: "Alcanzable", down: "Caída" }
  },
  config: {
    title: "Configuración",
    subtitle:
      "El archivo de configuración. Al guardarlo, dienes lo aplica reiniciando sus listeners: la caché y las rutas empiezan vacías, y también el histórico y los veredictos de las sondas sin [storage].",
    load_error: "No se puede cargar la configuración",
    no_file_title: "No hay archivo de configuración",
    no_file: "dienes se inició con los valores por defecto. Inícialo con <code>--config RUTA</code> o <code>DIENES_CONFIG</code> para editar aquí la configuración.",
    read_only_title: "Archivo de solo lectura",
    read_only: "dienes no puede escribir este archivo (un montaje de solo lectura, como un ConfigMap de Kubernetes). Los cambios que se hagan fuera de dienes se siguen aplicando.",
    not_applied: "El archivo no está aplicado: dienes sigue con la configuración anterior",
    applying: "Aplicando el archivo…",
    applied: "Aplicada",
    unsaved: "Cambios sin guardar",
    help: "Todas las opciones, con su valor por defecto, están en <code>config.example.toml</code>. Los secretos vienen de variables de entorno, nunca de este archivo.",
    validate: "Validar",
    valid: "La configuración es válida",
    save: "Guardar y aplicar",
    discard: "Descartar cambios",
    saved: "Configuración aplicada",
    apply_failed: "La configuración se ha guardado, pero no se puede aplicar",
    apply_slow: "La configuración se ha guardado, pero está tardando en aplicarse"
  },
  backup: {
    title: "Copia de seguridad",
    subtitle: "La base de datos que conserva el histórico y los veredictos de las sondas entre reinicios.",
    load_error: "No se puede cargar el estado del almacenamiento",
    off_title: "El almacenamiento está desactivado",
    off: "Todo se guarda en memoria y se pierde al reiniciar. Configura <code>path</code> en <code>[storage]</code> para guardarlo en un archivo SQLite.",
    database: "Base de datos",
    size: "Tamaño en disco",
    retention: "Consultas, conexiones y estadísticas guardadas",
    retention_value: "{days} días",
    export: "Exportar",
    export_help: "Descarga una copia de toda la base de datos: registro de consultas, conexiones, series temporales y veredictos.",
    download: "Descargar copia",
    import: "Importar",
    import_help: "Sustituye todos los datos guardados por los de una copia exportada por dienes. Lo que hay guardado ahora se pierde.",
    choose: "Elegir una copia…",
    confirm: "¿Sustituir todos los datos guardados por {file}?",
    replace: "Sustituir",
    imported: "Copia importada",
    import_error: "No se puede importar la copia: {error}",
    prune: "Limpiar",
    prune_help: "Borra ya lo que ha superado la retención, sin esperar a la pasada de cada hora, y devuelve al disco el espacio libre.",
    prune_now: "Limpiar ahora",
    pruned: "Base de datos limpiada: {size} en disco",
    prune_error: "No se puede limpiar la base de datos: {error}"
  },
  paths: {
    cache: { label: "Caché", help: "Respondida desde la caché de dienes, sin esperar a nada." },
    resolved: {
      label: "Resuelta",
      help: "No estaba en caché (o había caducado): resuelta en ese momento, mediante un upstream DoH o con la respuesta del upstream guardada."
    },
    stale: {
      label: "Caducada",
      help: "Los upstreams fallaron: se sirvió la última respuesta conocida con un TTL corto (RFC 8767)."
    },
    failed: { label: "Fallida", help: "No se pudo resolver nada: SERVFAIL." },
    local: {
      label: "Local",
      help: "Respondida por el propio dienes: consultas mal formadas, opcodes no soportados o el canario de DoH de Firefox."
    }
  },
  decisions: {
    untouched: {
      label: "Sin cambios",
      help: "Ninguna dirección candidata (o un tipo de registro que la política no trata): servida tal como la envió el upstream."
    },
    kept: {
      label: "Conservada",
      help: "Sus direcciones podían estar bloqueadas, pero todas eran alcanzables (o estaban caídas de todos modos): servida tal cual, con un TTL corto."
    },
    filtered: {
      label: "Filtrada",
      help: "Algunas direcciones estaban bloqueadas y se quitaron; se sirvieron las alcanzables."
    },
    substituted: {
      label: "Sustituida",
      help: "Todas las direcciones estaban bloqueadas: se sirvió en su lugar un sustituto alcanzable de su rango, sin usar el proxy."
    },
    rerouted: {
      label: "Desviada",
      help: "Todas las direcciones estaban bloqueadas, o el nombre está en un feed de dominios: la respuesta apunta a dienes, cuyo forwarder lleva el tráfico por el proxy."
    },
    proxy_down: {
      label: "Proxy caído",
      help: "Se habría desviado, pero el proxy no funciona: se sirvieron las direcciones reales (bloqueadas)."
    },
    suppressed: {
      label: "Suprimida",
      help: "Respuesta AAAA/HTTPS/SVCB vaciada porque se reemplazó la respuesta A del mismo nombre."
    }
  },
  causes: {
    cached: "un veredicto de sonda en caché",
    probed: "una sonda que la consulta esperó",
    over_budget: "una sonda que superó el presupuesto de tiempo, así que la dirección se dio por bloqueada",
    ip_feed: "un feed de bloqueos que incluye la dirección",
    domain_feed: "un feed de dominios que incluye el nombre",
    domain_config: "un dominio configurado para desviarse siempre"
  },
  reject: {
    busy: "Demasiadas conexiones",
    handshake: "Sin SNI de TLS ni Host de HTTP a tiempo",
    not_rerouted: "El dominio no está desviado",
    proxy: "El proxy no pudo llegar al destino"
  }
}
