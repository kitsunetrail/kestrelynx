<?php
// Writes lang_composer_version_table_test.go: the expected values of the
// version and requirement readers, produced by composer/semver itself.
//
// The inputs are hand_inputs.json (the cases picked by hand) and
// real_inputs.json (versions, requirements and affected-version ranges taken from the
// lock files and Packagist metadata of sample projects; see extract_inputs.py).
// The thinned real inputs are chosen by shape, in sorted order, so a run
// always writes the same file.
//
// usage (from this directory):
//   docker run --rm --entrypoint php -v "$PWD":/w \
//     composer@sha256:5b2137f112f939a92788ceb5e55f54859d9dbf467a44037cf7760bdda949f365 \
//     /w/gen_version_table.php > ../../lang_composer_version_table_test.go
//   gofmt -w ../../lang_composer_version_table_test.go

Phar::loadPhar('/usr/bin/composer', 'composer.phar');
require 'phar://composer.phar/vendor/autoload.php';

use Composer\Semver\Comparator;
use Composer\Semver\Constraint\Constraint;
use Composer\Semver\Constraint\MultiConstraint;
use Composer\Semver\Constraint\MatchAllConstraint;
use Composer\Semver\Intervals;
use Composer\Semver\VersionParser;

$vp = new VersionParser();

const ROW_VERSION_SHAPES = 3;
const ROW_CONSTRAINT_SHAPES = 3;

function semverVersion(): string
{
    foreach (json_decode(file_get_contents('phar://composer.phar/vendor/composer/installed.json'), true)['packages'] as $p) {
        if ($p['name'] === 'composer/semver') {
            return $p['version'];
        }
    }
    return '?';
}

function composerVersion(): string
{
    return \Composer\Composer::VERSION;
}

// goq writes a string as a Go literal; bytes outside printable ASCII are
// written as escapes.
function goq(string $s): string
{
    $o = '"';
    for ($i = 0; $i < strlen($s); $i++) {
        $c = $s[$i];
        $n = ord($c);
        if ($c === '"' || $c === '\\') {
            $o .= '\\' . $c;
        } elseif ($n >= 0x20 && $n < 0x7f) {
            $o .= $c;
        } elseif ($c === "\n") {
            $o .= '\\n';
        } elseif ($c === "\t") {
            $o .= '\\t';
        } else {
            $o .= sprintf('\\x%02x', $n);
        }
    }
    return $o . '"';
}

function gob(bool $b): string
{
    return $b ? 'true' : 'false';
}

function shape(string $s): string
{
    return preg_replace_callback('/\d+/', fn($m) => 'd' . min(strlen($m[0]), 8), $s);
}

// thin keeps the first $k inputs of each shape, in the given (sorted) order.
function thin(array $items, int $k): array
{
    $seen = [];
    $out = [];
    foreach ($items as $x) {
        $sh = shape($x);
        $seen[$sh] = ($seen[$sh] ?? 0) + 1;
        if ($seen[$sh] <= $k) {
            $out[] = $x;
        }
    }
    return $out;
}

function asciiOk(string $s): bool
{
    return !preg_match('/[^\x20-\x7e\t\n\v\f\r]/', $s);
}

// The reader declines an alias, a stability mark, a reference, white space
// inside the text and anything but ASCII, where VersionParser reads on.
function readVersion(string $s): ?string
{
    global $vp;
    if (strlen($s) > 128 || !asciiOk($s)) {
        return null;
    }
    $t = trim($s);
    if ($t === '' || preg_match('/[^\x21-\x7e]|[@#]/', $t)) {
        return null;
    }
    try {
        return $vp->normalize($t);
    } catch (\Throwable $e) {
        return null;
    }
}

function hasBranchLeaf($c): bool
{
    if ($c instanceof Constraint) {
        return strpos($c->getVersion(), 'dev-') === 0;
    }
    if ($c instanceof MultiConstraint) {
        foreach ($c->getConstraints() as $k) {
            if (hasBranchLeaf($k)) {
                return true;
            }
        }
    }
    return false;
}

function leaves($c): array
{
    if ($c instanceof Constraint) {
        return [$c->getVersion()];
    }
    $out = [];
    if ($c instanceof MultiConstraint) {
        foreach ($c->getConstraints() as $k) {
            $out = array_merge($out, leaves($k));
        }
    }
    return $out;
}

// readConstraint returns the parsed requirement, or null where the reader
// declines it (see the notes on the plan's reader in lang_composer_version.go).
function readConstraint(string $s)
{
    global $vp;
    if (strlen($s) > 1024 || !asciiOk($s) || strpos($s, '#') !== false || preg_match('/\d{19,}/', $s)) {
        return null;
    }
    $or = preg_split('{\s*\|\|?\s*}', trim($s));
    $terms = 0;
    foreach ($or as $o) {
        $and = preg_split('{(?<!^|as|[=>< ,]) *(?<!-)[, ](?!-) *(?!,|as|$)}', $o);
        $terms += count($and);
        if ($terms > 64) {
            return null;
        }
        foreach ($and as $p) {
            if (preg_match('{^([^,\s]++) ++as ++([^,\s]++)$}', $p) || preg_match('/[\t\n\v\f\r]/', $p)) {
                return null;
            }
        }
    }
    try {
        $c = $vp->parseConstraints($s);
    } catch (\Throwable $e) {
        return null;
    }
    return hasBranchLeaf($c) ? null : $c;
}

function isMatchAll($c): bool
{
    return $c instanceof MatchAllConstraint
        || ($c instanceof MultiConstraint && Intervals::compactConstraint($c) instanceof MatchAllConstraint);
}

function flex(string $s)
{
    $s = trim($s);
    if ($s === '') {
        return null;
    }
    $s = preg_replace('/^v?(\d++(?:\.\d++)?)\.x$/i', '$1.*', $s);
    $s = preg_replace('/^v?(\d++\.\d++)$/', '$1.*', $s);
    $s = preg_replace('/\.x$/', '.x-dev', $s);
    return readConstraint($s);
}

// versionsFor lists versions around the bounds of a requirement: each bound
// (its numbers only), the bound as a dev version, and the versions just
// below and above it.
function versionsFor($c, int $limit): array
{
    $out = [];
    foreach (array_slice(array_values(array_unique(leaves($c))), 0, 3) as $v) {
        $num = preg_replace('/-.*$/', '', $v);
        $parts = explode('.', $num);
        $out[] = $num;
        $out[] = $num . '-dev';
        $below = $parts;
        for ($i = count($below) - 1; $i >= 0; $i--) {
            if ((int)$below[$i] > 0) {
                $below[$i] = (string)((int)$below[$i] - 1);
                for ($j = $i + 1; $j < count($below); $j++) {
                    $below[$j] = '99';
                }
                $out[] = implode('.', $below);
                break;
            }
        }
        $above = $parts;
        $last = count($above) - 1;
        $above[$last] = (string)((int)$above[$last] + 1);
        $out[] = implode('.', $above);
    }
    return array_slice(array_values(array_unique($out)), 0, $limit);
}

$hand = json_decode(file_get_contents(__DIR__ . '/hand_inputs.json'), true);
$real = json_decode(file_get_contents(__DIR__ . '/real_inputs.json'), true);

$handVersions = $hand['v'];
$realVersions = thin($real['v'], ROW_VERSION_SHAPES);
$allVersions = array_values(array_unique(array_merge($handVersions, $realVersions)));

$handConstraints = $hand['c'];
$realConstraints = thin($real['c'], ROW_CONSTRAINT_SHAPES);
$advRanges = $real['a'];
$allConstraints = array_values(array_unique(array_merge($handConstraints, $realConstraints, $advRanges)));

$semver = semverVersion();
echo "// Code generated from composer/semver $semver (Composer " . composerVersion() . "); DO NOT EDIT.\n";
echo "package remediation\n\n";
echo "// composerSemverVersion is the composer/semver the expected values below come from.\n";
echo "const composerSemverVersion = " . goq($semver) . "\n\n";

// Normalization and stability.
echo "var composerNormalizeTable = []struct {\n\tin, want string\n\tok       bool\n\tstab     string\n}{\n";
foreach ($allVersions as $s) {
    $n = readVersion($s);
    if ($n === null) {
        echo "\t{" . goq($s) . ", \"\", false, \"\"},\n";
    } else {
        echo "\t{" . goq($s) . ", " . goq($n) . ", true, " . goq(VersionParser::parseStability($n)) . "},\n";
    }
}
echo "}\n\n";

// Order: versions that are not branches against each other and against
// branches. Two different branches have no order in composer/semver.
$cmpPool = [];
foreach (['1', '1.0', '1.0.0', '1.2.3', '1.2.3.4', '1.2.10', '1.2.9', '0.3.0', '0.3.5', '0.10.0', '0.0.3', '2.0.0', '2.0.0-beta1',
    '2.0.0-RC1', '2.0.0-rc2', '2.0.0-alpha3', '2.0.0-dev', '2.0.0-patch1', '2.0.0-p2', '2.0.0-pl3', '2.0.1', '10.0.0',
    '1.x-dev', '2.x-dev', '1.0.x-dev', '2010.01.02', '20100102', '1.0.0-beta.2', '1.0.0-beta.10', '1.0.0-RC1-dev', '99999999999999999999.1',
    '99999999999999999998.1', '7.4.21', '7.4.9', 'dev-main', 'dev-master', 'dev-foo'] as $s) {
    $n = readVersion($s);
    if ($n !== null) {
        $cmpPool[] = $n;
    }
}
$cmpPool = array_values(array_unique($cmpPool));
echo "var composerCompareTable = []struct {\n\ta, b string\n\twant int\n}{\n";
foreach ($cmpPool as $a) {
    foreach ($cmpPool as $b) {
        if (strpos($a, 'dev-') === 0 && strpos($b, 'dev-') === 0 && $a !== $b) {
            continue;
        }
        if (Comparator::equalTo($a, $b)) {
            $w = 0;
        } elseif (Comparator::lessThan($a, $b)) {
            $w = -1;
        } elseif (Comparator::greaterThan($a, $b)) {
            $w = 1;
        } else {
            fwrite(STDERR, "no order: $a $b\n");
            exit(1);
        }
        echo "\t{" . goq($a) . ", " . goq($b) . ", $w},\n";
    }
}
echo "}\n\n";

// Reading requirements.
echo "var composerConstraintTable = []struct {\n\tin   string\n\tok   bool\n\tstr  string\n\tall  bool\n}{\n";
$okConstraints = [];
foreach ($allConstraints as $s) {
    $c = readConstraint($s);
    if ($c === null) {
        echo "\t{" . goq($s) . ", false, \"\", false},\n";
    } else {
        $okConstraints[$s] = $c;
        echo "\t{" . goq($s) . ", true, " . goq((string)$c) . ", " . gob(isMatchAll($c)) . "},\n";
    }
}
echo "}\n\n";

// Whether a version meets a requirement.
$matchPool = ['0.3.0', '1.0.0', '1.2.3', '2.0.0', '2.0.0-dev', '7.4.21'];
$matchPool = array_filter($matchPool, fn($v) => readVersion($v) !== null);
echo "var composerMatchTable = []struct {\n\treq, ver string\n\twant     bool\n}{\n";
$handSet = array_flip($handConstraints);
$k = 0;
foreach ($okConstraints as $s => $c) {
    if (isset($handSet[$s])) {
        $vers = array_merge($matchPool, versionsFor($c, 4));
    } elseif (in_array($s, $advRanges, true)) {
        $vers = versionsFor($c, 6);
    } elseif ($k++ % 3 === 0) {
        $vers = versionsFor($c, 4);
    } else {
        continue;
    }
    foreach (array_values(array_unique($vers)) as $v) {
        $n = readVersion($v);
        if ($n === null || strpos($n, 'dev-') === 0) {
            continue;
        }
        echo "\t{" . goq($s) . ", " . goq($v) . ", " . gob($c->matches(new Constraint('==', $n))) . "},\n";
    }
}
echo "}\n\n";

// Whether two requirements share a version.
$pool = [];
foreach ([
    '*', '1.0', '^1.0', '^2.0', '>=1.0 <2.0', '>=2.0', '<1.0', '!=1.5', '!=1.0 !=2.0', '~1.2', '~1.2.3', '^0.3', '^0.0.3', '1.*', '2.0.*',
    '1.0 - 2.0', '>=1.0 <2.0 || >=3.0', '^1.0 || ^2.0', '<=1.0', '>1.0', '>=1.0,<1.0', '>1.0 <=1.0', '1.0.0-beta1', '>=1.0.0-beta1 <1.0.0', '^7.4 || ^8.0', '<0.0.0',
] as $s) {
    if (isset($okConstraints[$s])) {
        $pool[] = $s;
    }
}
$realOk = array_values(array_filter(array_keys($okConstraints), fn($s) => !isset($handSet[$s])));
foreach (range(0, 11) as $i) {
    if (count($realOk) > 0) {
        $pool[] = $realOk[intdiv($i * count($realOk), 12)];
    }
}
$pool = array_values(array_unique($pool));
echo "var composerIntersectTable = []struct {\n\ta, b  string\n\twant bool\n}{\n";
foreach ($pool as $a) {
    foreach ($pool as $b) {
        echo "\t{" . goq($a) . ", " . goq($b) . ", " . gob(Intervals::haveIntersections($okConstraints[$a], $okConstraints[$b])) . "},\n";
    }
}
echo "}\n\n";

// symfony/flex's reading of extra.symfony.require.
echo "var composerFlexTable = []struct {\n\tin  string\n\tok  bool\n\tstr string\n}{\n";
foreach ($hand['f'] as $s) {
    $c = flex($s);
    echo "\t{" . goq($s) . ", " . gob($c !== null) . ", " . goq($c === null ? '' : (string)$c) . "},\n";
}
echo "}\n";
