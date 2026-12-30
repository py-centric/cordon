// ignore: unused_import
import 'package:intl/intl.dart' as intl;
import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for Spanish Castilian (`es`).
class AppLocalizationsEs extends AppLocalizations {
  AppLocalizationsEs([String locale = 'es']) : super(locale);

  @override
  String get appTitle => 'Plano de Control Cordon';

  @override
  String get appSubtitle =>
      'Sandbox de Kernel de 5 Compuertas e Inspeccion de Red L3-L7';

  @override
  String get navProfiles => 'Perfiles';

  @override
  String get navGates => 'Carril de 5 Compuertas';

  @override
  String get navSimulator => 'Simulador L7';

  @override
  String get navConfig => 'Vista de Configuracion';

  @override
  String get navTelemetry => 'Flujo de Auditoria';

  @override
  String get themeLight => 'Claro';

  @override
  String get themeDark => 'Oscuro';

  @override
  String get themeHighContrast => 'Alto Contraste (7:1)';

  @override
  String get semanticLocaleToggle => 'Cambiar idioma de la interfaz';

  @override
  String get settingsLabel => 'Ajustes de pantalla';

  @override
  String get healthChecking => 'Verificando plano de control...';

  @override
  String healthOnline(String version) {
    return 'Plano de control en linea (v$version)';
  }

  @override
  String get healthOffline => 'Plano de control inaccesible';

  @override
  String get loadingLabel => 'Cargando';

  @override
  String get retryLabel => 'Reintentar';

  @override
  String get errorTitle => 'Solicitud fallida';

  @override
  String connectionErrorMessage(String baseUrl) {
    return 'No se puede acceder al plano de control Cordon en $baseUrl.';
  }

  @override
  String get timeoutErrorMessage =>
      'La solicitud agoto el tiempo de espera. Esta ocupado el plano de control?';

  @override
  String serverErrorMessage(int status, String message) {
    return 'HTTP $status: $message';
  }

  @override
  String get unexpectedErrorMessage =>
      'Respuesta inesperada del plano de control.';

  @override
  String get profilesTitle => 'Perfiles de Sandbox';

  @override
  String get profilesEmpty =>
      'No hay perfiles de sandbox registrados en este plano de control.';

  @override
  String profileCardLabel(String slug) {
    return 'Perfil de sandbox $slug';
  }

  @override
  String profileMeta(String fsMode, String netMode, String gitProtected) {
    return 'FS: $fsMode | NET: $netMode | .git RO: $gitProtected';
  }

  @override
  String get profileUseInSimulator => 'Simular';

  @override
  String profileUseInSimulatorSemantics(String slug) {
    return 'Usar perfil $slug en el Simulador L7';
  }

  @override
  String get gatesTitle => 'Carril de 5 Compuertas';

  @override
  String gateLabel(int number) {
    return 'Compuerta $number';
  }

  @override
  String get gate1Title => 'Compuerta 1: Espacio de Red e iptables';

  @override
  String get gate1Body =>
      'Ejecucion dedicada ip netns + iptables: agent-net 10.200.1.2/24 con route_localnet=1, TCP 80/443 REDIRECT a :8080, UDP 443 QUIC REJECT y FORWARD DROP por defecto.';

  @override
  String get gate2Title => 'Compuerta 2: AppArmor 4.0 MAC';

  @override
  String get gate2Body =>
      'Control de Acceso Obligatorio (abi <abi/4.0>) que niega sys_admin, net_admin y sys_ptrace, bloquea ejecucion en /tmp y protege ~/.ssh, ~/.aws y ~/.gnupg.';

  @override
  String get gate3Title => 'Compuerta 3: Bubblewrap VFS';

  @override
  String get gate3Body =>
      'Espacios de montaje, pid e ipc sin privilegios (--ro-bind / /) que ocultan 20 binarios destructivos con /dev/null, rechazan montajes RW en / o HOME y montan .git en solo lectura (EC-01).';

  @override
  String get gate4Title => 'Compuerta 4: mitmproxy Capa 7';

  @override
  String get gate4Body =>
      'Lista blanca de dominios con denegacion por defecto, bloqueo DoH, guardia de verbos HTTP mutantes FR-5.4 (POST bloqueado en registros de paquetes) y escaner de exfiltracion de 9 patrones.';

  @override
  String get gate5Title => 'Compuerta 5: Bufer Circular PCAP tshark';

  @override
  String get gate5Body =>
      'Captura de paquetes L3/L4 rotativa limitada a 1 GB junto con registros de auditoria JSONL estructurados y telemetria Prometheus.';

  @override
  String get simulatorTitle => 'Simulador de Politicas L7';

  @override
  String get simProfileLabel => 'Perfil';

  @override
  String get simProfileEmpty =>
      'No hay perfiles disponibles en este plano de control.';

  @override
  String get simUrlLabel => 'URL de Destino';

  @override
  String get simUrlRequired => 'La URL de destino es obligatoria';

  @override
  String get simMethodLabel => 'Metodo HTTP';

  @override
  String get simBodyLabel => 'Cuerpo de Solicitud (opcional)';

  @override
  String get simBodyHint =>
      'Carga escaneada en busca de credenciales filtradas';

  @override
  String get evaluateFlowButton => 'Evaluar Flujo L7';

  @override
  String get presetAllowLlm => 'Preajuste: POST LLM Permitido';

  @override
  String get presetBlockDoh => 'Preajuste: Bloquear Evasion DoH';

  @override
  String get presetBlockPyPiPost => 'Preajuste: Bloquear POST PyPI';

  @override
  String get presetBlockSecret => 'Preajuste: Bloquear Fuga de Secreto';

  @override
  String get simIdlePrompt =>
      'Configure un flujo y pulse Evaluar Flujo L7 para consultar el motor de politicas en vivo.';

  @override
  String simRequestSummary(String method, String url) {
    return '$method $url';
  }

  @override
  String get simVerdictLabel => 'Veredicto';

  @override
  String simVerdictSummary(String verdict, int status, String rule) {
    return '$verdict ($status) | Regla: $rule';
  }

  @override
  String get simReasonLabel => 'Motivo';

  @override
  String simLatencyLabel(int micros) {
    return 'Latencia de evaluacion: $micros us';
  }

  @override
  String get configTitle => 'Vista Previa del Plan de Lanzamiento';

  @override
  String get configContentLabel => 'Contenido Cordonfile';

  @override
  String get configContentRequired =>
      'El contenido de Cordonfile es obligatorio';

  @override
  String get configFormatLabel => 'Formato';

  @override
  String get compileButton => 'Vista Previa del Plan';

  @override
  String get configIdlePrompt =>
      'Pegue un Cordonfile, Cordonfile.toml o cordon.json para previsualizar su plan determinista de 5 compuertas.';

  @override
  String get planProfileLabel => 'Perfil';

  @override
  String get planWorkspaceLabel => 'Espacio de Trabajo';

  @override
  String get planGatesLabel => 'Compuertas Aplicadas';

  @override
  String get planCommandLabel => 'Comando';

  @override
  String get formatCordonfile => 'Cordonfile';

  @override
  String get formatToml => 'Cordonfile.toml';

  @override
  String get formatJson => 'cordon.json';

  @override
  String get eventsTitle => 'Flujo de Auditoria';

  @override
  String get eventsRefresh => 'Actualizar';

  @override
  String get eventsEmpty =>
      'Aun no hay eventos de auditoria. Evalue un flujo L7 para generar telemetria.';

  @override
  String eventCardLabel(String subject) {
    return 'Evento de auditoria: $subject';
  }

  @override
  String eventMeta(String plane, String severity, String verdict) {
    return '$plane | $severity | $verdict';
  }

  @override
  String get navSandboxes => 'Sandboxes';

  @override
  String get navJobs => 'Trabajos';

  @override
  String get navMicroVM => 'MicroVM';

  @override
  String get sandboxesTitle => 'Sandboxes';

  @override
  String get sandboxesNewTooltip => 'Nuevo Sandbox';

  @override
  String get sandboxesRefreshTooltip => 'Actualizar Sandboxes';

  @override
  String get jobsTitle => 'Trabajos';

  @override
  String get jobsRefreshTooltip => 'Actualizar Trabajos';

  @override
  String get microvmTitle => 'MicroVM';

  @override
  String get microvmRefreshTooltip => 'Actualizar MicroVM';

  @override
  String get microvmImagesTab => 'Imagenes';

  @override
  String get microvmSnapshotsTab => 'Instantaneas';

  @override
  String get toolbarRefresh => 'Actualizar';

  @override
  String get snapshotsCreateTitle => 'Crear Instantanea';

  @override
  String get snapshotsNameLabel => 'Nombre de Instantanea';

  @override
  String get snapshotsCreateButton => 'Crear';

  @override
  String get creating => 'Creando...';

  @override
  String get snapshotsOutputName => 'Nombre de Instantanea';

  @override
  String get attributionFooter =>
      'Desarrollado por PyCentric | Motor de Seguridad Cordon Capa 0 (ADR-L0-SEC-02) | AGPL-3.0-only | Fuente: https://github.com/pycentric/cordon';
}
