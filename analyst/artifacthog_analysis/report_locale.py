"""Presentation-only localization. Evidence, analyst notes and machine identifiers stay unchanged."""
import re

LANGUAGES=("en","es","both")
ES={
    # Common report vocabulary
    "Case":"Caso","Report time (UTC)":"Fecha del informe (UTC)","Analysis version":"Versión del analizador",
    "Platform":"Plataforma","Events":"Eventos","Candidate correlations":"Correlaciones candidatas",
    "Parsed subset limited":"Subconjunto analizado limitado","Collection limited":"Recolección limitada",
    "Evidence SHA-256":"SHA-256 de la evidencia","External digest compared":"Huella externa comparada",
    "Status validated":"Estado de recolección validado","Event counts":"Recuento de eventos",
    "Type":"Tipo","Count":"Cantidad","Collection outcomes":"Resultados de recolección","Status":"Estado",
    "Parser coverage":"Cobertura del analizador","Detection coverage":"Cobertura de detección","Artifact":"Artefacto",
    "Analysis limitations":"Limitaciones del análisis","Reason":"Motivo","Time basis":"Base temporal","Record":"Registro",
    "Fields":"Campos","Scope":"Alcance","Priority":"Prioridad","Finding type":"Tipo de hallazgo",
    "Recommended next step":"Siguiente acción recomendada","Coverage consideration":"Aspecto de cobertura",
    "Acquisitions":"Adquisiciones","Host label":"Identificador de equipo","Host":"Equipo","Manifest SHA-256":"SHA-256 del manifiesto",
    "Analyst version":"Versión del analizador","Partial collection":"Recolección parcial","Parser limited":"Análisis limitado",
    "Overall limited":"Resultado limitado","Outcomes":"Resultados","Finding ID":"ID de hallazgo","Rule":"Regla",
    "Disposition":"Estado de revisión","References":"Referencias","Details":"Detalles","Latest review":"Última revisión",
    "Recommendation":"Recomendación","Indicator":"Indicador","Gap seconds":"Diferencia en segundos",
    "Limitation":"Limitación","Kind":"Clase","Role":"Rol","Source":"Origen","Analyst":"Analista","Note":"Nota",
    "Limitations":"Limitaciones","Limited result":"Resultado limitado","Title":"Título","Warnings":"Advertencias",
    "Confidence":"Confianza","Evidence coverage and constraints":"Cobertura y restricciones de la evidencia",
    "Parser limitations":"Limitaciones del analizador","Any detection/analysis limit":"Cualquier límite de detección o análisis",
    "No independent digest compared":"Sin comparación de huella independiente","Status envelope not validated":"Estado de adquisición no validado",
    "Different analyst version":"Versión del analizador diferente",
    "Operator-labelled hosts":"Equipos identificados por el operador","Verified imports at ingestion":"Importaciones verificadas al incorporar",
    "Normalized events":"Eventos normalizados","Cross-host shared-IP candidate links":"Enlaces candidatos por IP compartida entre equipos",
    "Cross-host registered file-hash leads":"Coincidencias entre equipos por hash de archivo registrado",
    "Exact locally registered IOC matches":"Coincidencias exactas de IOC registrados localmente",
    "Findings by priority (excluding dismissed)":"Hallazgos por prioridad (sin descartados)",
    "Analyst dispositions":"Estados de revisión del analista","Recommended investigation priorities":"Prioridades de investigación recomendadas",
    "Acquisitions and provenance":"Adquisiciones y procedencia",
    "ArtifactHog — executive case summary":"ArtifactHog — resumen ejecutivo del caso",
    "ArtifactHog — technical case report":"ArtifactHog — informe técnico del caso",
    "ArtifactHog forensic report":"Informe forense de ArtifactHog","ArtifactHog — forensic report":"ArtifactHog — informe forense",
    "Verified internal consistency is not proof of authenticity or absence of compromise. Correlations are candidates, not attribution.":"La consistencia interna verificada no demuestra autenticidad ni ausencia de compromiso. Las correlaciones son candidatas, no una atribución.",
    "Complete event and correlation data are in the CSV and JSON exports.":"Los datos completos de eventos y correlaciones están en las exportaciones CSV y JSON.",
    "Suggested investigative priorities are not incident severity or attribution. Automated matches are candidates; confirmed/dismissed states are analyst decisions. Zero matches cannot establish a clean environment.":"Las prioridades de investigación sugeridas no equivalen a gravedad de incidente ni atribución. Las coincidencias automáticas son candidatas; confirmar o descartar son decisiones del analista. Cero coincidencias no demuestra que un entorno esté limpio.",
    "Review the technical report for source references, precise time bases, collection outcomes, IOC matches and limitations. Reverify original copies before escalation. No external service was queried.":"Consulte el informe técnico para las referencias de origen, bases temporales, resultados de recolección, coincidencias IOC y limitaciones. Vuelva a verificar las copias originales antes de escalar. No se consultó ningún servicio externo.",
    "Derived local index; sources were verified at ingestion, not re-read by this report. Reverify the original evidence independently. Host labels are operator-assigned; shared addresses are not proof of communication or compromise. Reports may contain sensitive evidence identifiers and analyst notes.":"Índice derivado local: las fuentes se verificaron al incorporarlas, no al generar este informe. Vuelva a verificar las evidencias originales de forma independiente. Los identificadores de equipo los asigna el operador; las direcciones compartidas no demuestran comunicación ni compromiso. Los informes pueden contener identificadores y notas sensibles.",
    "HTML tables are capped; full findings, links, IOC matches, review history and coverage are in technical.json and CSV exports. Verify the final SHA256SUMS inventory before use.":"Las tablas HTML tienen un límite; los hallazgos, enlaces, coincidencias IOC, historial de revisión y cobertura completos están en technical.json y los CSV. Verifique el inventario final SHA256SUMS antes de usarlo.",
    "Timeline ({shown} of {total} events)":"Cronología ({shown} de {total} eventos)",
    "Findings ({shown} of {total})":"Hallazgos ({shown} de {total})",
    "Cross-host candidate links ({shown} of {total})":"Enlaces candidatos entre equipos ({shown} de {total})",
    "Locally registered IOC matches ({shown} of {total})":"Coincidencias IOC registrados localmente ({shown} de {total})",
    "Review history ({shown} of {total})":"Historial de revisión ({shown} de {total})",
    "high":"Alta","medium":"Media","low":"Baja","informational":"Informativa",
    "unreviewed":"Sin revisar","investigating":"En investigación","confirmed":"Confirmado","dismissed":"Descartado",
    "candidate":"Candidato","candidate_same_acquisition":"Candidato de la misma adquisición",
    "true":"Sí","false":"No","True":"Sí","False":"No","Unknown":"Desconocido",
    "Collected":"Recolectado","Partial":"Parcial","Failed":"Fallido","Skipped":"Omitido","Unavailable":"No disponible",
    "NoData":"Sin datos","CompletedWithRecordedOutcomes":"Completado con resultados registrados",
    "parsed":"Analizado","limited":"Limitado","not_collected":"No recolectado",
    "process":"Proceso","network_connection":"Conexión de red","log_event":"Evento de registro",
    "audit_event":"Evento de auditoría","software_install_event":"Instalación de software","windows_event":"Evento de Windows",
    "socket_owner":"Propietario de socket","source":"Tiempo del origen","collector_end_observation":"Observación al finalizar la recolección",
    "remote_address":"Dirección remota","source_ip":"IP origen","destination_ip":"IP destino",
    "persistence_file_hash":"Hash de archivo de persistencia","shared_ip_observation":"Observación de IP compartida",
    "shared_registered_file_hash":"Hash de archivo registrado compartido",
    "PID reuse and collection timing may affect association":"La reutilización de PID y el momento de recolección pueden afectar a la asociación.",
    "Non-atomic same-namespace snapshot; inode or PID reuse may affect association":"Instantánea no atómica del mismo espacio de nombres; la reutilización de inodo o PID puede afectar a la asociación.",
    "Shared address and bounded time gap only; not communication, lateral movement or common compromise.":"Solo dirección compartida y diferencia temporal acotada; no demuestra comunicación, movimiento lateral ni compromiso común.",
    "Identical captured persistence-file hash on distinct operator-labelled hosts; no execution, time or maliciousness inference.":"Hash idéntico de archivo de persistencia capturado en equipos distintos identificados por el operador; no permite inferir ejecución, tiempo ni carácter malicioso.",
    "First qualifying pair per IP and distinct operator host labels; registered SHA-256 matches may link identical captured persistence files. No PID matching across hosts. Snapshot times are observations; shared infrastructure and clock skew can mislead. IOC matches are exact local observations, not verdicts.":"Primer par que cumple los criterios por IP y equipos distintos identificados por el operador; las coincidencias SHA-256 registradas pueden vincular archivos de persistencia idénticos capturados. No se correlacionan PID entre equipos. Las horas de instantánea son observaciones; la infraestructura compartida y la desviación de reloj pueden inducir a error. Las coincidencias IOC son observaciones exactas locales, no veredictos.",
    "Local derived case index, not original evidence or authenticated host identity; reverify source copies before relying on findings.":"Índice derivado local del caso, no evidencia original ni identidad autenticada del equipo; vuelva a verificar las copias de origen antes de confiar en los hallazgos.",
    # Known generated warnings; do not translate arbitrary evidence or operator notes.
    "analysis byte budget exceeded":"Se ha superado el presupuesto de bytes del análisis.",
    "parser or analysis limit; some records may be omitted":"Límite del analizador; pueden haberse omitido algunos registros.",
    "unknown capture architecture; endpoint byte order not inferred":"Arquitectura de captura desconocida; no se infiere el orden de bytes.",
    "invalid or different namespace socket owner omitted":"Se omitió un propietario de socket inválido o de otro espacio de nombres.",
    "EVTX has omitted records or reached decoder limit":"EVTX contiene registros omitidos o alcanzó el límite del decodificador.",
    "EVTX channel cap reached":"Se alcanzó el límite de canales EVTX.",
    "correlation cap reached":"Se alcanzó el límite de correlaciones.",
    "Browser databases and timezone-ambiguous classic logs are not decoded; EVTX and socket ownership are bounded subsets. No absence-of-compromise inference.":"Las bases de datos del navegador y los registros clásicos con zona horaria ambigua no se decodifican; EVTX y la propiedad de sockets son subconjuntos acotados. No se infiere ausencia de compromiso.",
    "finding limit reached":"Se alcanzó el límite de hallazgos.",
    "detection input unavailable; related rules cannot be fully evaluated":"Entrada de detección no disponible; no pueden evaluarse por completo las reglas relacionadas.",
    "artifact or total parsing byte limit reached":"Se alcanzó el límite de bytes por artefacto o total de análisis.",
    "invalid artifact structure":"Estructura del artefacto inválida.",
    "persistence hash observation limit reached":"Se alcanzó el límite de observaciones de hashes de persistencia.",
    "Security or System channel without normalized events; Windows event rules have incomplete coverage":"Canal Security o System sin eventos normalizados; las reglas de Windows tienen cobertura incompleta.",
    "unresolved_source":"Hora de origen sin resolver (marca de observación provisional)",
    "Browser databases and unrecognized classic logs are not decoded; recognized ambiguous authentication times are observation placeholders only. EVTX and socket ownership are bounded subsets. No absence-of-compromise inference.":"No se decodifican bases de datos del navegador ni registros clásicos no reconocidos; las horas de autenticación ambiguas son marcas de observación provisionales. EVTX y la propiedad de sockets son subconjuntos acotados. No se infiere ausencia de compromiso.",
    "Burst of failed Linux SSH authentications":"Ráfaga de autenticaciones SSH fallidas en Linux",
    "Review the source and account against approved administration; corroborate with independent authentication records.":"Revise el origen y la cuenta frente a la administración autorizada; corrobore con registros independientes.",
    "Privileged sudo command references a temporary executable":"Comando sudo privilegiado que referencia un ejecutable temporal",
    "Review the authorized change context and independently verify the referenced executable.":"Revise el contexto de cambios autorizados y verifique de forma independiente el ejecutable referenciado.",
    "Memory-backed executable observed in Linux process metadata":"Ejecutable respaldado por memoria observado en metadatos de procesos Linux",
    "Review process provenance and approved software; memfd alone does not establish maliciousness.":"Revise la procedencia del proceso y el software autorizado; memfd por sí solo no demuestra actividad maliciosa.",
    "Multiple Linux account password changes in a short interval":"Múltiples cambios de contraseñas de cuentas Linux en un intervalo breve",
    "Compare against authorized PAM rotation and recovery activity before escalation.":"Compare con la rotación PAM y la actividad de recuperación autorizadas antes de escalar.",
    "Known mining tool name in process metadata":"Nombre de herramienta de minería conocido en metadatos de procesos",
    "Confirm the exact executable identity and authorization; a name alone is not proof of mining or compromise.":"Confirme la identidad y autorización del ejecutable; el nombre por sí solo no prueba minería ni compromiso.",
    # Finding titles and suggested actions, keyed by known generated text.
    "Service installation recorded":"Instalación de servicio registrada",
    "Validate the service against approved change records and inspect the sealed event.":"Valide el servicio con los registros de cambios aprobados e inspeccione el evento sellado.",
    "Scheduled task registration or modification recorded":"Registro o modificación de tarea programada",
    "Validate the task against authorized administration and deployment records.":"Valide la tarea con los registros de administración y despliegue autorizados.",
    "Security audit log cleared":"Registro de auditoría de seguridad borrado",
    "Confirm authorized log maintenance and obtain independent logging evidence.":"Confirme el mantenimiento autorizado de registros y obtenga evidencias de registro independientes.",
    "Service executable references a temporary location":"Ejecutable del servicio en una ubicación temporal",
    "Inspect the service configuration and verify the referenced binary independently.":"Inspeccione la configuración del servicio y verifique de forma independiente el binario referenciado.",
    "Scheduled task executable references a temporary location":"Ejecutable de tarea programada en una ubicación temporal",
    "Review the task configuration and independently verify the executable.":"Revise la configuración de la tarea y verifique el ejecutable de forma independiente.",
    "Nonempty dynamic-loader preload configuration":"Configuración no vacía de precarga del cargador dinámico",
    "Review the loader configuration using separately authorized evidence; presence alone is not malware.":"Revise la configuración del cargador mediante evidencias autorizadas por separado; su mera presencia no implica malware.",
    "World-writable system persistence file":"Archivo de persistencia del sistema escribible por cualquier usuario",
    "Confirm captured permissions and determine whether the configuration is legitimately writable.":"Confirme los permisos capturados y determine si la configuración es legítimamente escribible.",
    "Non-root-owned system service or loader file":"Archivo de servicio o cargador del sistema de propietario no root",
    "Validate ownership against package and deployment policy.":"Valide la propiedad según las políticas de paquetes y despliegue.",
    "System persistence symlink targets a temporary location":"Enlace simbólico de persistencia hacia una ubicación temporal",
    "Review the link and target using approved evidence; do not follow the link during analysis.":"Revise el enlace y su destino mediante evidencias aprobadas; no siga el enlace durante el análisis.",
    "Process image observed in a temporary location":"Imagen de proceso observada en una ubicación temporal",
    "Confirm legitimate installers or support tooling before escalation.":"Confirme si corresponde a instaladores legítimos o herramientas de soporte antes de escalar.",
    "Burst of failed Windows logons from one recorded source IP":"Ráfaga de inicios de sesión fallidos de Windows desde una IP origen registrada",
    "Review authentication records, source identity, service health and approved testing.":"Revise registros de autenticación, identidad de origen, estado del servicio y pruebas autorizadas.",
}

DYNAMIC={
    "invalid process records omitted":"registros de proceso inválidos omitidos",
    "invalid connection records omitted":"registros de conexión inválidos omitidos",
    "invalid installation records omitted":"registros de instalación inválidos omitidos",
    "lines without unambiguous UTC timestamps omitted":"líneas sin marcas UTC inequívocas omitidas",
    "recognized authentication records retained with unresolved source time":"registros de autenticación reconocidos conservados sin hora de origen resuelta",
    "oversized log lines omitted":"líneas de registro demasiado grandes omitidas",
    "malformed socket rows omitted":"filas de socket malformadas omitidas",
    "malformed or unprocessed records":"registros malformados o sin procesar",
}

def languages(value):
    if value not in LANGUAGES:raise ValueError("language must be en, es or both")
    return ("en","es") if value=="both" else (value,)

def wording(lang,value,**kwargs):
    if lang not in ("en","es"):raise ValueError("single report language required")
    if not isinstance(value,str):value=str(value)
    result=value
    if lang=="es":
        result=ES.get(value,value)
        if result==value:
            match=re.fullmatch(r"([0-9]+) (.+)",value)
            if match and match[2] in DYNAMIC:result=match[1]+" "+DYNAMIC[match[2]]
    return result.format(**kwargs) if kwargs else result

def warning_rows(items,lang):
    return [{**item,"reason":wording(lang,item["reason"])} for item in items]

def finding_display(item,lang):
    return {key:wording(lang,item[key]) for key in ("title","recommendation","severity","disposition") if key in item}
