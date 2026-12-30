import 'package:cordon_flutter_client/l10n/app_localizations.dart';
import 'package:flutter/material.dart';

import '../async_value.dart';
import '../cordon_api_client.dart';
import '../models.dart';
import '../widgets/state_views.dart';

class SandboxesPane extends StatefulWidget {
  const SandboxesPane({super.key, required this.client});

  final CordonApiClient client;

  @override
  State<SandboxesPane> createState() => _SandboxesPaneState();
}

class _SandboxesPaneState extends State<SandboxesPane> {
  AsyncValue<List<SandboxRecord>> _sandboxes = const AsyncValue.loading();

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    setState(() => _sandboxes = const AsyncValue.loading());
    try {
      final sandboxes = await widget.client.fetchSandboxes();
      if (!mounted) return;
      setState(() => _sandboxes = AsyncValue.success(sandboxes));
    } catch (error) {
      if (!mounted) return;
      setState(() => _sandboxes = AsyncValue.failure(error));
    }
  }

  Future<void> _showCreateDialog() async {
    final nameController = TextEditingController();
    final profiles = (await CordonApiClient().fetchProfiles()).map((p) => p.name).toList();

    if (!mounted) return;
    final result = await showDialog<Map<String, String>>(
      context: context,
      builder: (context) {
        String selected = profiles.isNotEmpty ? profiles.first : 'rust-dev';
        return StatefulBuilder(
          builder: (context, setState) => AlertDialog(
            title: const Text('Create New Sandbox'),
            content: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  TextField(
                    controller: nameController,
                    decoration: const InputDecoration(
                      labelText: 'Sandbox Name',
                      hintText: 'my-sandbox',
                    ),
                    onSubmitted: (_) => Navigator.pop(context),
                  ),
                  const SizedBox(height: 16),
                  DropdownButtonFormField<String>(
                    initialValue: profiles.isNotEmpty ? profiles.first : 'rust-dev',
                    decoration: const InputDecoration(
                      labelText: 'Profile',
                    ),
                    items: [
                      for (final p in profiles)
                        DropdownMenuItem(value: p, child: Text(p)),
                    ],
                    onChanged: (value) => setState(() => selected = value!),
                  ),
                ],
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(context),
                child: const Text('Cancel'),
              ),
              FilledButton(
                onPressed: () {
                  Navigator.pop(context, {'name': nameController.text, 'profile': selected});
                },
                child: const Text('Create'),
              ),
            ],
          ),
        );
      },
    );

    if (result != null && mounted) {
      final name = result['name']!;
      final profile = result['profile']!;
      try {
        await widget.client.createSandbox(
          name: name,
          profile: profile,
          workspace: '.',
        );
        _load();
      } catch (error) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Failed to create sandbox: $error')),
        );
      }
    }
  }

  Future<void> _showSandboxDetails(SandboxRecord sandbox) async {
    showModalBottomSheet(
      context: context,
      isScrollControlled: true,
      builder: (context) => DraggableScrollableSheet(
        initialChildSize: 0.6,
        maxChildSize: 0.9,
        minChildSize: 0.4,
        expand: false,
        builder: (context, scrollController) => SingleChildScrollView(
          controller: scrollController,
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'Sandbox Details',
                style: Theme.of(context).textTheme.headlineSmall,
              ),
              const SizedBox(height: 16),
              _DetailRow('ID', sandbox.id),
              _DetailRow('Name', sandbox.name),
              _DetailRow('Profile', sandbox.profile),
              _DetailRow('Workspace', sandbox.workspace),
              _DetailRow('Status', sandbox.status.wire),
              _DetailRow('Created', sandbox.createdAt),
              _DetailRow('Updated', sandbox.updatedAt),
              if (sandbox.lastError != null) ...[
                const SizedBox(height: 8),
                Text('Last Error:', style: Theme.of(context).textTheme.labelLarge),
                Text(sandbox.lastError!, style: Theme.of(context).textTheme.bodyMedium?.copyWith(color: Colors.red)),
              ],
            ],
          ),
        ),
      ),
    );
  }

  Future<void> _runSandbox(SandboxRecord sandbox) async {
    try {
      await widget.client.runSandbox(sandbox.id);
      _refresh();
    } catch (error) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Failed to start sandbox: $error')),
      );
    }
  }

  Future<void> _stopSandbox(SandboxRecord sandbox) async {
    try {
      await widget.client.stopSandbox(sandbox.id);
      _refresh();
    } catch (error) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Failed to stop sandbox: $error')),
      );
    }
  }

  Future<void> _restartSandbox(SandboxRecord sandbox) async {
    try {
      await widget.client.stopSandbox(sandbox.id);
      await widget.client.runSandbox(sandbox.id);
      _refresh();
    } catch (error) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Failed to restart sandbox: $error')),
      );
    }
  }

  Future<void> _deleteSandbox(SandboxRecord sandbox) async {
    final confirm = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Delete Sandbox'),
        content: Text('Are you sure you want to delete "${sandbox.name}"? This action cannot be undone.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('Delete')),
        ],
      ),
    );

    if (confirm == true) {
      try {
        await widget.client.deleteSandbox(sandbox.id);
        _refresh();
      } catch (error) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Failed to delete sandbox: $error')),
        );
      }
    }
  }

  Future<void> _viewLogs(SandboxRecord sandbox) async {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('View logs for ${sandbox.name} - navigate to Jobs tab')),
    );
  }

  Future<void> _cloneSandbox(SandboxRecord sandbox) async {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('Clone not yet implemented')),
    );
  }

  void _refresh() {
    setState(() {
      _sandboxes = const AsyncValue.loading();
      _load();
    });
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 16, 16, 0),
          child: Row(
            children: [
              Expanded(
                child: Text(
                  l10n.sandboxesTitle,
                  key: const Key('sandboxes-title'),
                  style: Theme.of(context).textTheme.headlineSmall,
                ),
              ),
              IconButton(
                key: const Key('sandboxes-refresh'),
                tooltip: l10n.sandboxesRefreshTooltip,
                onPressed: _load,
                icon: const Icon(Icons.refresh),
              ),
              IconButton(
                key: const Key('sandboxes-new'),
                tooltip: l10n.sandboxesNewTooltip,
                onPressed: _showCreateDialog,
                icon: const Icon(Icons.add),
              ),
            ],
          ),
        ),
        Expanded(child: _buildContent()),
      ],
    );
  }

  Widget _buildContent() {
    if (_sandboxes.isLoading) return const LoadingSkeleton();

    if (_sandboxes.isFailure) {
      return ErrorStateView(
        message: describeApiError(_sandboxes.error!, AppLocalizations.of(context)!, widget.client.baseUrl),
        onRetry: _load,
      );
    }

    final sandboxes = _sandboxes.data ?? const <SandboxRecord>[];
    if (sandboxes.isEmpty) {
      return EmptyStateView(
        icon: Icons.storage_outlined,
        message: 'No sandboxes created yet. Tap the + button to create one.',
      );
    }

    return ListView.separated(
      padding: const EdgeInsets.all(16),
      itemCount: sandboxes.length,
      separatorBuilder: (_, __) => const SizedBox(height: 8),
      itemBuilder: (context, index) {
        final sandbox = sandboxes[index];
        return _SandboxListTile(
          sandbox: sandbox,
          onTap: () => _showSandboxDetails(sandbox),
          onStart: () => _runSandbox(sandbox),
          onStop: () => _stopSandbox(sandbox),
          onRestart: () => _restartSandbox(sandbox),
          onDelete: () => _deleteSandbox(sandbox),
          onClone: () => _cloneSandbox(sandbox),
          onViewLogs: () => _viewLogs(sandbox),
        );
      },
    );
  }
}

class _SandboxListTile extends StatelessWidget {
  const _SandboxListTile({
    required this.sandbox,
    required this.onTap,
    required this.onStart,
    required this.onStop,
    required this.onRestart,
    required this.onDelete,
    required this.onClone,
    required this.onViewLogs,
  });

  final SandboxRecord sandbox;
  final VoidCallback onTap;
  final VoidCallback onStart;
  final VoidCallback onStop;
  final VoidCallback onRestart;
  final VoidCallback onDelete;
  final VoidCallback onClone;
  final VoidCallback onViewLogs;

  @override
  Widget build(BuildContext context) {
    final isRunning = sandbox.status == SandboxStatus.running;
    final statusColor = isRunning ? Colors.green : Colors.orange;

    return Card(
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(12),
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Text(
                              sandbox.name,
                              style: Theme.of(context).textTheme.titleMedium?.copyWith(
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(width: 8),
                            Container(
                              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                              decoration: BoxDecoration(
                                color: statusColor.withValues(alpha: 0.1),
                                borderRadius: BorderRadius.circular(12),
                                border: Border.all(color: statusColor),
                              ),
                              child: Text(
                                sandbox.status.wire,
                                style: TextStyle(
                                  fontSize: 11,
                                  fontWeight: FontWeight.w600,
                                  color: statusColor,
                                ),
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 4),
                        Text(
                          sandbox.profile,
                          style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: Theme.of(context).colorScheme.primary,
                            fontWeight: FontWeight.w500,
                          ),
                        ),
                        Text(
                          sandbox.workspace,
                          style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: Theme.of(context).colorScheme.onSurfaceVariant,
                          ),
                        ),
                      ],
                    ),
                  ),
                  PopupMenuButton<String>(
                    onSelected: (value) {
                      switch (value) {
                        case 'start': onStart(); break;
                        case 'stop': onStop(); break;
                        case 'restart': onRestart(); break;
                        case 'logs': onViewLogs(); break;
                        case 'clone': onClone(); break;
                        case 'delete': onDelete(); break;
                      }
                    },
                    itemBuilder: (context) => [
                      PopupMenuItem(value: 'start', enabled: !isRunning, child: const Text('Start')),
                      PopupMenuItem(value: 'stop', enabled: isRunning, child: const Text('Stop')),
                      PopupMenuItem(value: 'restart', child: const Text('Restart')),
                      PopupMenuItem(value: 'logs', child: const Text('View Logs')),
                      PopupMenuItem(value: 'clone', child: const Text('Clone')),
                      const PopupMenuDivider(),
                      PopupMenuItem(value: 'delete', child: const Text('Delete', style: TextStyle(color: Colors.red))),
                    ],
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _DetailRow extends StatelessWidget {
  const _DetailRow(this.label, this.value);

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 100,
            child: Text(
              '$label:',
              style: Theme.of(context).textTheme.labelMedium?.copyWith(
                color: Theme.of(context).colorScheme.onSurfaceVariant,
              ),
            ),
          ),
          Expanded(child: Text(value, style: Theme.of(context).textTheme.bodyMedium)),
        ],
      ),
    );
  }
}