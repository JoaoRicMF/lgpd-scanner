<?php

declare(strict_types=1);

namespace LgpdScanner\Scanner;

/**
 * Implementacao de producao para resolucao DNS usando dns_get_record (A e AAAA).
 */
final class SystemDnsResolver implements DnsResolverInterface
{
    public function resolve(string $hostname): array
    {
        $ips = [];

        $records = @dns_get_record($hostname, DNS_A | DNS_AAAA);
        if (is_array($records)) {
            foreach ($records as $record) {
                if (isset($record['ip']) && is_string($record['ip'])) {
                    $ips[] = $record['ip'];
                }
                if (isset($record['ipv6']) && is_string($record['ipv6'])) {
                    $ips[] = $record['ipv6'];
                }
            }
        }

        // Fallback para gethostbynamel caso o resolver local nao retorne A via dns_get_record.
        if ($ips === []) {
            $fallback = @gethostbynamel($hostname);
            if (is_array($fallback)) {
                foreach ($fallback as $ip) {
                    if (is_string($ip)) {
                        $ips[] = $ip;
                    }
                }
            }
        }

        return array_values(array_unique($ips));
    }
}
