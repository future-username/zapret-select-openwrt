import { readfile } from 'fs';

const source = json(readfile(ARGV[0]));
const known = {
    domain: 'full:',
    domain_suffix: '',
    domain_keyword: 'keyword:',
    domain_regex: 'regex:',
    ip_cidr: '',
    network: '',
    port_range: ''
};
if (source.version != 2 || type(source.rules) != 'array' || !length(source.rules))
    die('Unsupported Forkop list format');

for (let i = 0; i < length(source.rules); i++) {
    const rule = source.rules[i];
    for (let key in rule) {
        if (!exists(known, key) || type(rule[key]) != 'array')
            die('Unsupported Forkop field: ' + key);
    }
    if (rule.network || rule.port_range) {
        if (length(keys(rule)) != 3 || !rule.ip_cidr || !rule.network || !rule.port_range)
            die('Unsupported scoped Forkop rule');
        for (let j = 0; j < length(rule.network); j++) {
            const proto = rule.network[j];
            if (proto != 'tcp' && proto != 'udp') die('Unsupported network protocol');
            for (let k = 0; k < length(rule.port_range); k++) {
                const range = match(rule.port_range[k], /^([0-9]+):([0-9]+)$/);
                if (!range) die('Unsupported port range');
                for (let n = 0; n < length(rule.ip_cidr); n++)
                    print(proto, ':', range[1], '-', range[2], ':', rule.ip_cidr[n], '\n');
            }
        }
    } else {
        if (rule.ip_cidr && length(keys(rule)) != 1)
            die('Unsupported combined IP/domain rule');
        for (let key in rule)
            for (let j = 0; j < length(rule[key]); j++)
                print(known[key], rule[key][j], '\n');
    }
}
