{{-- Plain markup on purpose: this package does not require a component library. --}}
<div>
    <div class="flex items-center justify-between mb-6">
        <h1 class="text-2xl font-bold">{{ __('CSP Violation Dashboard') }}</h1>
        <select wire:model.live="days" class="select select-bordered" aria-label="{{ __('Period') }}">
            <option value="1">{{ __('Last 24 hours') }}</option>
            <option value="7">{{ __('Last 7 days') }}</option>
            <option value="14">{{ __('Last 14 days') }}</option>
            <option value="30">{{ __('Last 30 days') }}</option>
        </select>
    </div>

    {{-- Statistics Cards --}}
    <dl class="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
        @foreach([
            __('Total Violations') => $totalViolations,
            __('Unique Violations') => $uniqueViolations,
            __('Enforced') => $enforcedCount,
            __('Report Only') => $reportOnlyCount,
        ] as $label => $value)
            <div class="card bg-base-100 border border-base-300 p-4">
                <dt class="text-sm">{{ $label }}</dt>
                <dd class="text-2xl font-bold">{{ number_format($value) }}</dd>
            </div>
        @endforeach
    </dl>

    <div class="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
        @foreach([
            [__('Violations by Directive'), __('Directive'), $violationsByDirectiveChart, __('No violation data available.')],
            [__('New Violations per Day'), __('Day'), $violationTrendChart, __('No trend data available.')],
        ] as [$title, $heading, $chart, $empty])
            <section class="card bg-base-100 border border-base-300 p-4">
                <h2 class="text-lg font-bold mb-2">{{ $title }}</h2>
                @if(count($chart['data']['labels'] ?? []) > 0)
                    <table class="table table-sm">
                        <thead>
                            <tr>
                                <th scope="col">{{ $heading }}</th>
                                <th scope="col">{{ __('Violations') }}</th>
                            </tr>
                        </thead>
                        <tbody>
                            @foreach($chart['data']['labels'] as $index => $label)
                                <tr>
                                    <td>{{ $label }}</td>
                                    <td>{{ number_format($chart['data']['datasets'][0]['data'][$index] ?? 0) }}</td>
                                </tr>
                            @endforeach
                        </tbody>
                    </table>
                @else
                    <p>{{ $empty }}</p>
                @endif
            </section>
        @endforeach
    </div>

    {{-- Top Blocked URIs and Recent Violations --}}
    <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section class="card bg-base-100 border border-base-300 p-4">
            <h2 class="text-lg font-bold mb-2">{{ __('Top Blocked URIs') }}</h2>
            @forelse($topBlockedUris as $item)
                <div class="flex items-center justify-between p-2 border-b last:border-b-0">
                    <span class="text-sm truncate flex-1" title="{{ $item['full_uri'] }}">{{ $item['uri'] }}</span>
                    <span class="badge ml-2">{{ number_format($item['count']) }}</span>
                </div>
            @empty
                <p>{{ __('No blocked URIs recorded.') }}</p>
            @endforelse
        </section>

        <section class="card bg-base-100 border border-base-300 p-4">
            <h2 class="text-lg font-bold mb-2">{{ __('Recent Violations') }}</h2>
            @forelse($recentViolations as $violation)
                <div class="flex items-center gap-4 p-2 border-b last:border-b-0">
                    <div class="flex-1 min-w-0">
                        <div class="font-medium truncate">{{ $violation['directive'] }}</div>
                        <div class="text-sm truncate">{{ $violation['blocked_uri'] }}</div>
                    </div>
                    <div class="text-right shrink-0">
                        <span class="badge">{{ $violation['occurrence_count'] }}x</span>
                        <div class="text-xs">{{ $violation['last_seen'] }}</div>
                    </div>
                </div>
            @empty
                <p>{{ __('No violations recorded.') }}</p>
            @endforelse
        </section>
    </div>

    {{-- CSP Configuration Info --}}
    <section class="card bg-base-100 border border-base-300 p-4 mt-6">
        <h2 class="text-lg font-bold mb-2">{{ __('Current Configuration') }}</h2>
        <dl class="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
                <dt class="inline">{{ __('CSP Enabled:') }}</dt>
                <dd class="inline font-medium">{{ config('artisanpack.security.csp.enabled', true) ? __('Yes') : __('No') }}</dd>
            </div>
            <div>
                <dt class="inline">{{ __('Mode:') }}</dt>
                <dd class="inline font-medium">{{ config('artisanpack.security.csp.reportOnly', false) ? __('Report Only') : __('Enforcing') }}</dd>
            </div>
            <div>
                <dt class="inline">{{ __('Preset:') }}</dt>
                <dd class="inline font-medium">{{ ucfirst(config('artisanpack.security.csp.preset', 'livewire')) }}</dd>
            </div>
        </dl>
    </section>
</div>
