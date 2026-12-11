import 'package:cordon_flutter_client/l10n/app_localizations.dart';
import 'package:flutter/material.dart';

import '../async_value.dart';
import '../cordon_api_client.dart';
import '../models.dart';
import '../widgets/state_views.dart';

/// Jobs pane: consumes `GET /api/v1/jobs` and renders the job list.
class JobsPane extends StatefulWidget {
  const JobsPane({super.key, required this.client});

  final CordonApiClient client;

  @override
  State<JobsPane> createState() => _JobsPaneState();
}

class _JobsPaneState extends State<JobsPane> {
  AsyncValue<List<JobRecord>> _jobs = const AsyncValue.loading();

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    setState(() => _jobs = const AsyncValue.loading());
    try {
      final jobs = await widget.client.fetchJobs();
      if (!mounted) return;
      setState(() => _jobs = AsyncValue.success(jobs));
    } catch (error) {
      if (!mounted) return;
      setState(() => _jobs = AsyncValue.failure(error));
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
                  l10n.jobsTitle,
                  key: const Key('jobs-title'),
                  style: Theme.of(context).textTheme.headlineSmall,
                ),
              ),
              IconButton(
                key: const Key('jobs-refresh'),
                tooltip: l10n.toolbarRefresh,
                onPressed: () => setState(() => _jobs = const AsyncValue.loading()),
                icon: const Icon(Icons.refresh),
              ),
            ],
          ),
        ),
        Expanded(child: _buildContent()),
      ],
    );
  }

  Widget _buildContent() {
    if (_jobs.isLoading) return const LoadingSkeleton();

    if (_jobs.isFailure) {
      return ErrorStateView(
        message: describeApiError(_jobs.error!, AppLocalizations.of(context)!, widget.client.baseUrl),
        onRetry: () => setState(() => _jobs = const AsyncValue.loading()),
      );
    }

    final jobs = _jobs.data ?? const <JobRecord>[];
    if (jobs.isEmpty) {
      return EmptyStateView(
        icon: Icons.work_outline,
        message: 'No jobs yet. Start a sandbox to create a job.',
      );
    }

    return ListView.separated(
      padding: const EdgeInsets.all(16),
      itemCount: jobs.length,
      separatorBuilder: (_, __) => const SizedBox(height: 8),
      itemBuilder: (context, index) {
        final job = jobs[index];
        return _JobListTile(
          job: job,
          onTap: () => _showJobDetails(job),
          onViewLogs: () => _viewLogs(job),
          onStop: () => _stopJob(job),
        );
      },
    );
  }

  Future<void> _showJobDetails(JobRecord job) async {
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
                'Job Details',
                style: Theme.of(context).textTheme.headlineSmall,
              ),
              const SizedBox(height: 16),
              _DetailRow('Job ID', job.jobId),
              _DetailRow('Sandbox', job.sandboxId),
              _DetailRow('Status', job.status.wire),
              _DetailRow('PID', job.pid?.toString() ?? 'N/A'),
              _DetailRow('Exit Code', job.exitCode?.toString() ?? 'N/A'),
              _DetailRow('Started', job.startedAt),
              _DetailRow('Ended', job.endedAt ?? 'Running'),
              _DetailRow('Kind', job.kind.wire),
              const SizedBox(height: 8),
              Text('Command:', style: Theme.of(context).textTheme.labelLarge),
              SelectableText(
                job.command.join(' '),
                style: const TextStyle(fontFamily: 'monospace'),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Future<void> _viewLogs(JobRecord job) async {
    try {
      final logs = await widget.client.fetchJobLogs(job.jobId);
      if (!mounted) return;

      showModalBottomSheet(
        context: context,
        isScrollControlled: true,
        builder: (context) => DraggableScrollableSheet(
          initialChildSize: 0.7,
          maxChildSize: 0.9,
          minChildSize: 0.3,
          expand: false,
          builder: (context, scrollController) => Column(
            children: [
              Padding(
                padding: const EdgeInsets.all(16),
                child: Row(
                  children: [
                    Text('Logs: ${job.jobId}', style: Theme.of(context).textTheme.titleLarge),
                    const Spacer(),
                    IconButton(
                      icon: const Icon(Icons.close),
                      onPressed: () => Navigator.pop(context),
                    ),
                  ],
                ),
              ),
              Expanded(
                child: ListView.separated(
                  controller: ScrollController(),
                  padding: const EdgeInsets.all(16),
                  itemCount: logs.length,
                  separatorBuilder: (_, __) => const SizedBox(height: 4),
                  itemBuilder: (context, index) => SelectableText(
                    logs[index],
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                  ),
                ),
              ),
            ],
          ),
        ),
      );
    } catch (error) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Failed to fetch logs: $error')),
      );
    }
  }

  Future<void> _stopJob(JobRecord job) async {
    try {
      await widget.client.stopSandbox(job.sandboxId);
      _load();
    } catch (error) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Failed to stop job: $error')),
      );
    }
  }
}

class _JobListTile extends StatelessWidget {
  const _JobListTile({
    required this.job,
    required this.onTap,
    required this.onViewLogs,
    required this.onStop,
  });

  final JobRecord job;
  final VoidCallback onTap;
  final VoidCallback onViewLogs;
  final VoidCallback onStop;

  @override
  Widget build(BuildContext context) {
    final isRunning = job.status == JobStatus.running;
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
                              job.sandboxId,
                              style: Theme.of(context).textTheme.titleMedium?.copyWith(
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(width: 8),
                            Container(
                              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                              decoration: BoxDecoration(
                                color: job.status == JobStatus.running
                                    ? Colors.green.withValues(alpha: 0.1)
                                    : Colors.orange.withValues(alpha: 0.1),
                                borderRadius: BorderRadius.circular(12),
                                border: Border.all(color: job.status == JobStatus.running ? Colors.green : Colors.orange),
                              ),
                              child: Text(
                                job.status.wire,
                                style: TextStyle(
                                  fontSize: 11,
                                  fontWeight: FontWeight.w600,
                                  color: job.status == JobStatus.running ? Colors.green : Colors.orange,
                                ),
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 4),
                        Text(
                          job.command.join(' '),
                          style: Theme.of(context).textTheme.bodySmall?.copyWith(
                            color: Theme.of(context).colorScheme.onSurfaceVariant,
                          ),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                      ],
                    ),
                  ),
                  PopupMenuButton<String>(
                    onSelected: (value) {
                      switch (value) {
                        case 'logs': onViewLogs(); break;
                        case 'stop': onStop(); break;
                      }
                    },
                    itemBuilder: (context) => [
                      PopupMenuItem(value: 'logs', child: const Text('View Logs')),
                      PopupMenuItem(value: 'stop', child: const Text('Stop Job')),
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