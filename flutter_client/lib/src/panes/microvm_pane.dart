import 'package:cordon_flutter_client/l10n/app_localizations.dart';
import 'package:flutter/material.dart';

import '../async_value.dart';
import '../cordon_api_client.dart';
import '../models.dart' as models;
import '../widgets/state_views.dart';

class MicroVMPane extends StatefulWidget {
  const MicroVMPane({super.key, required this.client});

  final CordonApiClient client;

  @override
  State<MicroVMPane> createState() => _MicroVMPaneState();
}

class _MicroVMPaneState extends State<MicroVMPane> with SingleTickerProviderStateMixin {
  late final TabController _tabController;
  AsyncValue<List<models.ImageInfo>> _images = const AsyncValue.loading();
  AsyncValue<List<models.SnapshotInfo>> _snapshots = const AsyncValue.loading();
  String? _snapshotName;

  @override
  void initState() {
    super.initState();
    _tabController = TabController(length: 2, vsync: this);
    _loadImages();
    _loadSnapshots();
  }

  @override
  void dispose() {
    _tabController.dispose();
    super.dispose();
  }

  Future<void> _loadImages() async {
    setState(() => _images = const AsyncValue.loading());
    try {
      final images = await widget.client.fetchImages();
      if (!mounted) return;
      setState(() => _images = AsyncValue.success(images));
    } catch (error) {
      if (!mounted) return;
      setState(() => _images = AsyncValue.failure(error));
    }
  }

  Future<void> _loadSnapshots() async {
    setState(() => _snapshots = const AsyncValue.loading());
    try {
      final snapshots = await widget.client.fetchSnapshots();
      if (!mounted) return;
      setState(() => _snapshots = AsyncValue.success(snapshots));
    } catch (error) {
      if (!mounted) return;
      setState(() => _snapshots = AsyncValue.failure(error));
    }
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
                  l10n.microvmTitle,
                  key: const Key('microvm-title'),
                  style: Theme.of(context).textTheme.headlineSmall,
                ),
              ),
              IconButton(
                key: const Key('microvm-refresh'),
                tooltip: l10n.microvmRefreshTooltip,
                onPressed: () {
                  _loadImages();
                  _loadSnapshots();
                },
                icon: const Icon(Icons.refresh),
              ),
            ],
          ),
        ),
        TabBar(
          controller: _tabController,
          tabs: [
            Tab(icon: const Icon(Icons.storage), text: l10n.microvmImagesTab),
            Tab(icon: const Icon(Icons.backup), text: l10n.microvmSnapshotsTab),
          ],
        ),
        Expanded(
          child: TabBarView(
            controller: _tabController,
            children: [
              _buildImagesTab(),
              _buildSnapshotsTab(),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildImagesTab() {
    if (_images.isLoading) return const LoadingSkeleton();

    if (_images.isFailure) {
      return ErrorStateView(
        message: describeApiError(_images.error!, AppLocalizations.of(context)!, widget.client.baseUrl),
        onRetry: _loadImages,
      );
    }

    final images = _images.data ?? const <models.ImageInfo>[];
    if (images.isEmpty) {
      return EmptyStateView(
        icon: Icons.storage_outlined,
        message: 'No MicroVM images found. Place kernel/rootfs images in /var/lib/cordon/images.',
      );
    }

    return ListView.separated(
      padding: const EdgeInsets.all(16),
      itemCount: images.length,
      separatorBuilder: (_, __) => const SizedBox(height: 8),
      itemBuilder: (context, index) {
        final image = images[index];
        return Card(
          child: ListTile(
            leading: Icon(
              image.kind == 'kernel' ? Icons.memory : Icons.drive_file_move,
              color: Theme.of(context).colorScheme.primary,
            ),
            title: Text(image.name),
            subtitle: Text('${image.kind} • ${_formatBytes(image.sizeBytes)}'),
            trailing: Text(image.path, style: Theme.of(context).textTheme.bodySmall),
          ),
        );
      },
    );
  }

  Widget _buildSnapshotsTab() {
    final l10n = AppLocalizations.of(context);
    if (_snapshots.isLoading) return const LoadingSkeleton();

    if (_snapshots.isFailure) {
      return ErrorStateView(
        message: describeApiError(_snapshots.error!, AppLocalizations.of(context)!, widget.client.baseUrl),
        onRetry: _loadSnapshots,
      );
    }

    final snapshots = _snapshots.data ?? const <models.SnapshotInfo>[];
    if (snapshots.isEmpty) {
      return Column(
        children: [
          Expanded(child: EmptyStateView(
            icon: Icons.backup_outlined,
            message: 'No snapshots created yet. Start a Firecracker sandbox and create a snapshot.',
          )),
          Padding(
            padding: const EdgeInsets.all(16),
            child: _SnapshotCreateForm(onCreate: _createSnapshot),
          ),
        ],
      );
    }

    return Column(
      children: [
        Expanded(
          child: ListView.separated(
            padding: const EdgeInsets.all(16),
            itemCount: snapshots.length,
            separatorBuilder: (_, __) => const SizedBox(height: 8),
            itemBuilder: (context, index) {
              final snapshot = snapshots[index];
              return Card(
                child: ListTile(
                  leading: const Icon(Icons.backup, color: Colors.blue),
                  title: Text(snapshot.name),
                  subtitle: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('${snapshot.vmStateBytes ~/ 1024 ~/ 1024} MB state / ${snapshot.memoryBytes ~/ 1024 ~/ 1024} MB memory'),
                      if (snapshot.modifiedAt != null)
                        Text('Modified: ${snapshot.modifiedAt}'),
                    ],
                  ),
                  trailing: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      IconButton(
                        tooltip: 'Restore',
                        icon: const Icon(Icons.restore),
                        onPressed: () => _restoreSnapshot(snapshot.name),
                      ),
                      IconButton(
                        tooltip: 'Delete',
                        icon: const Icon(Icons.delete_outline, color: Colors.red),
                        onPressed: () => _deleteSnapshot(snapshot.name),
                      ),
                    ],
                  ),
                ),
              );
              },
            ),
          ),
        Padding(
          padding: const EdgeInsets.all(16),
          child: _SnapshotCreateForm(onCreate: _createSnapshot),
        ),
      ],
    );
  }

  Future<void> _createSnapshot(String name) async {
    try {
      await widget.client.createSnapshot(name);
      _loadSnapshots();
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Snapshot "$name" created')),
      );
    } catch (error) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Failed to create snapshot: $error')),
      );
    }
  }

  Future<void> _restoreSnapshot(String name) async {
    final confirm = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Restore Snapshot'),
        content: Text('Are you sure you want to restore snapshot "$name"? This will overwrite the current sandbox state.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('Restore')),
        ],
      ),
    );

    if (confirm == true) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Restore snapshot "$name" - not yet implemented')),
      );
    }
  }

  Future<void> _deleteSnapshot(String name) async {
    final confirm = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Delete Snapshot'),
        content: Text('Are you sure you want to delete snapshot "$name"? This cannot be undone.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Cancel')),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: Colors.red),
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Delete'),
          ),
        ],
      ),
    );

    if (confirm == true) {
      try {
        await widget.client.deleteSnapshot(name);
        _loadSnapshots();
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Snapshot "$name" deleted')),
        );
      } catch (error) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Failed to delete snapshot: $error')),
        );
      }
    }
  }

  String _formatBytes(int bytes) {
    if (bytes >= 1024 * 1024 * 1024) {
      return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(1)} GB';
    } else if (bytes >= 1024 * 1024) {
      return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
    } else if (bytes >= 1024) {
      return '${(bytes / 1024).toStringAsFixed(1)} KB';
    }
    return '$bytes B';
  }
}

class _SnapshotCreateForm extends StatefulWidget {
  const _SnapshotCreateForm({required this.onCreate});

  final Future<void> Function(String name) onCreate;

  @override
  State<_SnapshotCreateForm> createState() => _SnapshotCreateFormState();
}

class _SnapshotCreateFormState extends State<_SnapshotCreateForm> {
  final _controller = TextEditingController();
  bool _loading = false;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  Future<void> _create() async {
    final name = _controller.text.trim();
    if (name.isEmpty) return;

    setState(() => _loading = true);
    try {
      await widget.onCreate(name);
      _controller.clear();
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Snapshot "$name" created')),
      );
    } catch (error) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Failed to create snapshot: $error')),
      );
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(l10n.snapshotsCreateTitle, style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 12),
            TextField(
              controller: _controller,
              decoration: InputDecoration(
                labelText: l10n.snapshotsNameLabel,
                border: const OutlineInputBorder(),
              ),
              onSubmitted: (_) => _create(),
            ),
            const SizedBox(height: 12),
            FilledButton.icon(
              onPressed: _loading ? null : _create,
              icon: _loading
                  ? const SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Icon(Icons.add),
              label: Text(_loading ? l10n.creating : l10n.snapshotsCreateButton),
            ),
          ],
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