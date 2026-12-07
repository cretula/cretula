# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 h4lo-void
#
# Checks the shape of .github/workflows/release.yml and
# release-candidate.yml (and the permissions and action pins of every
# workflow) from the parsed YAML, not from its layout.
# scripts/test_release_scripts.sh runs it once per check:
#
#   ruby scripts/check_release_workflow.rb <repo> <check>
#   ruby scripts/check_release_workflow.rb <repo> step-run <job> <step name>
#   ruby scripts/check_release_workflow.rb <repo> rc-step-run <job> <step name>
#
# Prints "ok: <what>" and exits 0, or prints why and exits 1. The checks
# first-step-run, guard-run, step-run, rc-step-run and release-key-pins print
# data for the caller instead.
# Ruby standard library only (yaml, digest); Ruby 2.6 or later.

require 'yaml'
require 'digest'

$root, $check = ARGV
$wfdir = File.join($root.to_s, '.github', 'workflows')

def die(msg)
  puts msg
  exit 1
end

def ok(msg)
  puts "ok: #{msg}"
  exit 0
end

def load_wf(path)
  YAML.safe_load(File.read(path))
end

# YAML 1.1 reads the key `on` as true.
def triggers(wf)
  wf.key?('on') ? wf['on'] : wf[true]
end

def workflows
  Dir.glob(File.join($wfdir, '*.{yml,yaml}')).sort.map { |f| [File.basename(f), load_wf(f)] }
end

R = load_wf(File.join($wfdir, 'release.yml'))
JOBS = R['jobs'] || {}
RC = load_wf(File.join($wfdir, 'release-candidate.yml'))
RC_JOBS = RC['jobs'] || {}
SIGNER = %w[install_signer.ps1 messages.zh-TW.txt run.ps1 sign_release.ps1].freeze
INSTALL_PREFIX = '  #   [Net.ServicePointManager]'.freeze
# The one-time setup command: install_signer.ps1 from the commit main
# points at, run only if its SHA-256 is pinned in release-candidate.yml of
# that commit.
INSTALL_CMD = [
  %q([Net.ServicePointManager]::SecurityProtocol = 'Tls12';),
  %q($c = (Invoke-RestMethod -UseBasicParsing https://api.github.com/repos/cretula/cretula/branches/main).commit.sha;),
  %q($u = "https://raw.githubusercontent.com/cretula/cretula/$c";),
  %q($f = "$env:TEMP\install_signer.ps1";),
  %q(Invoke-WebRequest -UseBasicParsing "$u/ops/signer/install_signer.ps1" -OutFile $f;),
  %q($w = (Invoke-WebRequest -UseBasicParsing "$u/.github/workflows/release-candidate.yml").Content;),
  %q[if ($c -match '^[0-9a-f]{40}$' -and $w -match ('(?m)^ +' + (Get-FileHash $f).Hash.ToLower() + '  ops/signer/install_signer\.ps1\r?$'))],
  %q[{ powershell -NoProfile -ExecutionPolicy Bypass -File $f -Commit $c }],
  %q[else { Write-Host 'STOP: install_signer.ps1 is not the one pinned on main' -ForegroundColor Red }]
].join(' ').freeze
STATUS_STEP = "Record the list's SHA-256 on the candidate commit".freeze
STATUS_DESC = 'desc="release-v$VERSION.txt sha256=$LIST_SHA256 ci-run=$CI_RUN"'.freeze
CANDIDATE_IF = [
  "github.event.workflow_run.conclusion == 'success'",
  "github.event.workflow_run.event == 'push'",
  "github.event.workflow_run.head_branch == 'main'",
  "github.event.workflow_run.path == '.github/workflows/ci.yml'",
  'github.event.workflow_run.head_repository.full_name == github.repository'
].join(' && ').freeze
IF_RELEASE = "needs.gate.outputs.mode == 'release'".freeze
SCRIPTS = %w[ci_gate.sh check_sbom.sh release_manifest.sh sbom.sh verify_signed.sh].freeze
PIN_RUN = %q(printf '%s' "$RELEASE_SCRIPTS_SHA256" | sha256sum -c --strict -).freeze
TRUSTED = '$GITHUB_WORKSPACE/trusted/scripts'.freeze
GUARD_STEP = 'The candidate sets no cargo configuration or build script'.freeze
LIST_STEP = 'The downloaded list is the one verify-signed checked'.freeze
SKIP = "steps.state.outputs.published == 'no'".freeze

def job(name)
  JOBS[name] || die("release.yml has no job #{name}")
end

def step(jobname, stepname)
  job(jobname)['steps'].find { |s| s['name'] == stepname } || die("#{jobname}: no step \"#{stepname}\"")
end

# The lines of a shell or PowerShell text that are not comment lines, so a
# line that is only commented out does not count.
def code_lines(text)
  text.to_s.lines.reject { |l| l =~ /\A\s*#/ }.join
end

case $check
when 'trigger'
  on = triggers(R)
  die("on: #{on.inspect}") unless on.is_a?(Hash) && on.keys == ['workflow_dispatch']
  ok('the only trigger is workflow_dispatch')

when 'inputs'
  i = triggers(R)['workflow_dispatch']['inputs'] || {}
  die("inputs: #{i.keys.inspect}") unless i.keys == %w[version commit mode]
  %w[version commit].each do |k|
    die("#{k}: #{i[k].inspect}") unless i[k]['type'] == 'string' && i[k]['required'] == true
  end
  m = i['mode']
  unless m['type'] == 'choice' && m['options'] == %w[rehearsal release] &&
         m['default'] == 'rehearsal' && m['required'] == true
    die("mode: #{m.inspect}")
  end
  ok('inputs version, commit, and mode: rehearsal (default) or release')

when 'jobs'
  die("top-level permissions: #{R['permissions'].inspect}") unless R['permissions'] == {}
  # github-release runs before publish: a taken tag name stops the run
  # while nothing is on crates.io yet.
  want = {
    'gate' => [{ 'contents' => 'read', 'actions' => 'read' }, nil, nil, nil],
    'verify-signed' => [{ 'contents' => 'read' }, nil, nil, 'gate'],
    'github-release' => [{ 'contents' => 'write' }, 'release', IF_RELEASE, %w[gate verify-signed]],
    'publish' => [{ 'contents' => 'read', 'id-token' => 'write' }, 'release', IF_RELEASE, %w[gate verify-signed github-release]]
  }
  die("jobs: #{JOBS.keys.inspect}") unless JOBS.keys == want.keys
  want.each do |n, (perm, env, cond, needs)|
    j = JOBS[n]
    die("#{n}: permissions #{j['permissions'].inspect}") unless j['permissions'] == perm
    die("#{n}: environment #{j['environment'].inspect}") unless j['environment'] == env
    die("#{n}: if #{j['if'].inspect}") unless j['if'] == cond
    die("#{n}: needs #{j['needs'].inspect}") unless j['needs'] == needs
  end
  outs = job('gate')['outputs']
  die("gate outputs: #{outs.inspect}") unless outs['mode'] == '${{ steps.target.outputs.mode }}'
  vo = job('verify-signed')['outputs'] || {}
  die("verify-signed outputs: #{vo.inspect}") unless vo['list_sha256'] == '${{ steps.signed.outputs.list_sha256 }}'
  ok('jobs, needs, conditions, environments and permissions')

when 'list-hash'
  %w[github-release publish].each do |n|
    steps = job(n)['steps']
    dl = steps.index { |s| s['uses'].to_s.start_with?('actions/download-artifact@') }
    s = dl && steps[dl + 1]
    unless s && s['name'] == LIST_STEP && (s['env'] || {})['LIST_SHA256'] == '${{ needs.verify-signed.outputs.list_sha256 }}' &&
           s['run'].include?('sha256sum -c --strict -')
      die("#{n}: the step after the download does not check the list against verify-signed's hash")
    end
  end
  ok('github-release and publish check the downloaded list against the hash verify-signed checked')

when 'no-candidate-code'
  channel = File.read(File.join($root, 'rust-toolchain.toml'))[/^channel = "([^"]+)"$/, 1]
  die("RUSTUP_TOOLCHAIN is #{R['env']['RUSTUP_TOOLCHAIN'].inspect}, rust-toolchain.toml says #{channel.inspect}") unless channel && R['env']['RUSTUP_TOOLCHAIN'] == channel
  guards = []
  JOBS.each do |n, j|
    steps = j['steps']
    code = ->(s) { s['run'].to_s.lines.reject { |l| l =~ /\A\s*#/ }.join }
    cargo = steps.each_index.select { |k| code.call(steps[k]) =~ /(^|[\s;&|(])cargo\s/ }
    next if cargo.empty?
    cargo.each do |k|
      code.call(steps[k]).scan(/(?:^|[\s;&|(])cargo\s+([a-z-]+)([^\n]*)/).each do |sub, rest|
        die("#{n}: cargo #{sub} is not package or publish") unless %w[package publish].include?(sub)
        die("#{n}: cargo #{sub} without --no-verify") unless rest.include?('--no-verify')
      end
      die("#{n}: cargo runs outside the candidate checkout") unless steps[k]['working-directory'] == 'candidate'
    end
    g = steps.index { |s| s['name'] == GUARD_STEP }
    die("#{n}: no \"#{GUARD_STEP}\" step before cargo") unless g && g < cargo.min
    guards << steps[g]['run']
  end
  die('the guard steps differ') unless guards.uniq.size == 1 && guards.size == 2
  ok('cargo only packages and publishes with --no-verify, after the guard, with the toolchain fixed')

when 'guard-run'
  print job('verify-signed')['steps'].find { |s| s['name'] == GUARD_STEP }['run']
  exit 0

when 'first-step'
  s = job('gate')['steps'][0]
  die("gate's first step is #{s['name'].inspect}") unless s['name'] == 'Started by hand from main'
  want = {
    'EVENT' => '${{ github.event_name }}', 'REF' => '${{ github.ref }}',
    'IN_VERSION' => '${{ inputs.version }}', 'IN_COMMIT' => '${{ inputs.commit }}',
    'IN_MODE' => '${{ inputs.mode }}'
  }
  die("its env is #{s['env'].inspect}") unless s['env'] == want
  die("its id is #{s['id'].inspect}") unless s['id'] == 'target' && s['shell'] == 'bash'
  die('it reads ${{ }} inside run') if s['run'].include?('${{')
  ok("gate's first step, its inputs bound to github.event_name, github.ref and inputs")

when 'first-step-run'
  print job('gate')['steps'][0]['run']
  exit 0

when 'writers'
  writers = []
  workflows.each do |b, w|
    scan = lambda do |where, p|
      if p == 'write-all' || (p.is_a?(Hash) && p['contents'] == 'write')
        writers << where
      end
    end
    scan.call(b, w['permissions'])
    (w['jobs'] || {}).each { |n, j| scan.call("#{b}/#{n}", j['permissions']) }
  end
  die("contents: write in #{writers.inspect}") unless writers == ['release.yml/github-release']
  ok('only release.yml/github-release can write to the repository')

when 'pinned-actions'
  bad = []
  workflows.each do |b, w|
    (w['jobs'] || {}).each do |n, j|
      uses = (j['steps'] || []).map { |s| s['uses'] }.compact
      uses << j['uses'] if j['uses']
      uses.each { |u| bad << "#{b}/#{n}: #{u}" unless u =~ /\A[^@\s]+@[0-9a-f]{40}\z/ }
    end
  end
  die("not pinned to a commit: #{bad.inspect}") unless bad.empty?
  ok('every action is pinned to a full commit SHA')

when 'trusted-scripts'
  JOBS.each do |n, j|
    steps = j['steps']
    steps.each do |s|
      next unless s['uses'].to_s.start_with?('actions/checkout@')
      path = (s['with'] || {})['path']
      die("#{n}: a checkout without path trusted or candidate") unless %w[trusted candidate].include?(path)
      if path == 'trusted' && s['with']['ref'] != '${{ github.sha }}'
        die("#{n}: the trusted checkout is not github.sha")
      end
    end
    users = []
    steps.each_with_index do |s, k|
      r = s['run'].to_s
      die("#{n}/#{s['name']}: runs a script that is not from #{TRUSTED}") if r.gsub(TRUSTED, '') =~ %r{scripts/}
      if r.include?('"$S/') && !r.include?(%(S="#{TRUSTED}"))
        die("#{n}/#{s['name']}: uses $S without setting it to #{TRUSTED}")
      end
      users << k if r.include?(TRUSTED)
    end
    next if users.empty?
    tc = steps.index { |s| s['uses'].to_s.start_with?('actions/checkout@') && (s['with'] || {})['path'] == 'trusted' }
    pin = steps.index { |s| s['run'].to_s.strip == PIN_RUN && s['working-directory'] == 'trusted' }
    die("#{n}: no trusted checkout before the pinned-hash check") unless tc && pin && tc < pin
    die("#{n}: a release script runs before the pinned-hash check") unless pin < users.min
  end
  ok('release scripts come only from the trusted checkout of github.sha, after the pinned-hash check')

when 'pins'
  lines = R['env']['RELEASE_SCRIPTS_SHA256'].to_s.lines.map(&:chomp).reject(&:empty?)
  names = []
  lines.each do |l|
    m = %r{\A([0-9a-f]{64})  scripts/([a-z_]+\.sh)\z}.match(l) or die("not a pin line: #{l}")
    names << m[2]
    actual = Digest::SHA256.file(File.join($root, 'scripts', m[2])).hexdigest
    unless actual == m[1]
      die("scripts/#{m[2]} is #{actual}, release.yml pins #{m[1]}: update RELEASE_SCRIPTS_SHA256")
    end
  end
  die("pinned scripts: #{names.inspect}") unless names == SCRIPTS
  ok('the pinned hashes match scripts/')

when 'release-key-pins'
  puts R['env']['RELEASE_KEY_FINGERPRINTS'].to_s.lines.map(&:strip).reject(&:empty?).sort
  exit 0

when 'release-keys'
  # Every release is checked against the pinned release keys: the step
  # before the signature check writes them unconditionally (first use
  # included), and the check passes them to verify_signed.sh verify.
  die('release.yml: FIRST_USE_FINGERPRINTS is still there') if R['env'].key?('FIRST_USE_FINGERPRINTS')
  pins = R['env']['RELEASE_KEY_FINGERPRINTS'].to_s.lines.map(&:strip).reject(&:empty?)
  die("RELEASE_KEY_FINGERPRINTS: #{pins.inspect}") unless !pins.empty? && pins.all? { |l| l =~ %r{\ASHA256:[A-Za-z0-9+/]{43}\z} }
  prev = code_lines(step('verify-signed', 'allowed_signers of the newest signed release')['run'])
  write = %q(printf '%s' "$RELEASE_KEY_FINGERPRINTS" > "$p/pins")
  i = prev.index(write)
  die('verify-signed does not write RELEASE_KEY_FINGERPRINTS to $p/pins') unless i
  die('verify-signed writes the pins only after it may stop early') unless prev.index('exit').nil? || i < prev.index('exit')
  chk = code_lines(step('verify-signed', 'Check the signatures')['run'])
  die('the signature check does not pass the pinned keys to verify_signed.sh verify') unless
    chk.include?(%q("$S/verify_signed.sh" verify "$p/pins" "$(cat "$p/path")" "$(cat "$p/order")"))
  ok('every release is checked against RELEASE_KEY_FINGERPRINTS')

when 'publish-precheck'
  # publish packs the candidate and compares it with the signed list
  # before the token exchange and before cargo publish.
  ps = job('publish')['steps']
  pre = ps.index { |s| s['name'] == 'The crate to upload matches the signed list' }
  auth = ps.index { |s| s['uses'].to_s.start_with?('rust-lang/crates-io-auth-action@') }
  pub = ps.index { |s| s['name'] == 'Publish' }
  die('publish: no step compares the crate to upload with the signed list') unless pre
  die('publish: the comparison comes after the token exchange or cargo publish') unless auth && pub && pre < auth && pre < pub
  r = code_lines(ps[pre]['run'])
  ['cargo package --no-verify', '"$S/release_manifest.sh" build', '"$S/release_manifest.sh" compare "$m"'].each do |x|
    die("publish: the comparison step lacks #{x}") unless r.include?(x)
  end
  die('publish: the comparison step is conditional') if ps[pre].key?('if')
  ok('publish compares the crate it would upload with the signed list before uploading')

when 'tag-and-release'
  names = job('github-release')['steps'].map { |s| s['name'] }
  a = names.index('Create the tag on the candidate commit')
  b = names.index('Create, check and publish the GitHub release')
  die("github-release steps: #{names.inspect}") unless a && b && a < b
  t = code_lines(step('github-release', 'Create the tag on the candidate commit')['run'])
  ['-X POST', '/git/refs")', '"$S/ci_gate.sh" tag', '/git/ref/tags/v$VERSION"'].each do |x|
    die("the tag step lacks #{x}") unless t.include?(x)
  end
  r = code_lines(step('github-release', 'Create, check and publish the GitHub release')['run'])
  [%q(gh api -X POST "repos/$R/releases" --input), '-F draft=false', 'check_release "$id"', 'tag_on_commit'].each do |x|
    die("the release step lacks #{x}") unless r.include?(x)
  end
  # Every file must have been uploaded by github-actions[bot].
  c0 = r.index('check_release() {')
  c1 = r.index('tag_on_commit() {')
  unless c0 && c1 && c0 < c1 &&
         r[c0...c1].include?(%q(if ! jq -e '[.assets[] | .uploader.login == "github-actions[bot]"] | all' "$w/rel.json"))
    die('check_release does not check that github-actions[bot] uploaded every file')
  end
  # Once the draft exists, every stop goes through after_draft, an EXIT
  # trap set before the draft is made: it deletes this run's draft, a public
  # release this run had not asked to publish yet, and a public one that
  # fails check_release; it keeps one GitHub cannot be read for.
  f0 = r.index('after_draft() {')
  f1 = r.index('trap after_draft EXIT')
  mk = r.index(%q(gh api -X POST "repos/$R/releases"))
  fn = f0 && f1 && f0 < f1 ? r[f0...f1] : ''
  rdel = %q(gh api -X DELETE "repos/$R/releases/$rid")
  own = /if \[ "\$rid" = "\$id" \]; then\n(.*?)\n\s*fi/m.match(fn)
  sw = /if \[ "\$sent" = no \]; then\n(.*?)\n\s*continue\n\s*fi/m.match(fn)
  cm = /check_release "\$rid" \|\| crc=\$\?\n\s*case "\$crc" in\n\s*0\)[^\n]*\n\s*1\)\n(.*?)\n\s*;;\n\s*\*\)([^\n]*)\n\s*esac/m.match(fn)
  # It reads this run's id and every release GitHub lists for the tag
  # (another id published first, or a draft whose id never came back).
  unless mk && f1 && f1 < mk && fn.include?('trap - EXIT') && fn.include?('exit "$rc"') &&
         fn.include?(%q({ [ -z "$id" ] || echo "$id"; releases_for_tag | cut -d ' ' -f 1; } | LC_ALL=C sort -u > "$w/again")) &&
         fn.include?(%q(done 3< "$w/again")) &&
         own && own[1].include?(rdel) && sw && sw[1].include?(rdel) && cm && cm[1].include?(rdel) && !cm[2].include?('DELETE')
    die('a stop after the draft was made does not delete the draft and a wrong public release, or deletes one it could not read')
  end
  # After the upload and before the request to publish: the files are
  # checked, then the release is still a draft.
  up = r.index('--data-binary "@$r/$f"')
  pc = up && r.index(/^\s*check_release "\$id"$/, up)
  g = r.index(%q(gh_get "repos/$R/releases/$id" "$w/now.json"))
  d = r.index(%q([ "$(jq -r '.draft' "$w/now.json")" = true ] || {))
  p = r.index('-F draft=false')
  unless up && pc && p && mk < up && up < pc && pc < p
    die('the release step does not check the uploaded files before publishing them')
  end
  unless g && d && pc < g && g < d && d < p && r =~ /\n\s*sent=yes\n\s*gh api -X PATCH "repos\/\$R\/releases\/\$id" -F draft=false/
    die('the release step does not check that the release is still a draft right before publishing it')
  end
  # The list of releases for the tag is read with retries, as gh_get reads.
  l0 = r.index('releases_for_tag() {')
  l1 = r.index('gh_get() {')
  lf = l0 && l1 && l0 < l1 ? r[l0...l1] : ''
  die('releases_for_tag does not try three times') unless lf.include?('for i in 1 2 3; do') && lf.include?('return 0') && lf.include?('return 1')
  # Once published: deleted only when GitHub answered and it differs
  # (status 1); kept when GitHub could not be read (any other status).
  after = r[r.index('-F draft=false')..-1]
  del = %q(gh api -X DELETE "repos/$R/releases/$id")
  m = /check_release "\$id" \|\| rc=\$\?\n.*tag_on_commit \|\| rc=\$\?.*\n\s*case "\$rc" in\n\s*0\) ;;\n\s*1\)\n(.*?)\n\s*;;\n\s*\*\)\n(.*?)\n\s*;;\n\s*esac/m.match(after)
  unless m && m[1].include?(del) && m[1].include?('exit 1') && !m[2].include?('DELETE') && m[2].include?('exit 1')
    die('the release step does not delete a published release that fails the check, or deletes one it could not read')
  end
  die('the check after publishing does not end the after_draft trap first') unless
    after =~ /tag_on_commit \|\| rc=\$\?; fi\n\s*trap - EXIT\n\s*case "\$rc" in/
  # A re-run that finds the release published checks it and says which
  # way it failed, and never deletes it.
  r0 = r.index('if [ "$draft" = false ]; then')
  r1 = r.index('deleting the unpublished draft')
  rerun = r0 && r1 && r0 < r1 ? r[r0...r1] : ''
  unless ['check_release "$id" || rc=$?', 'tag_on_commit || rc=$?', 'it is not deleted automatically', 'could not be read to check it: re-run'].all? { |x| rerun.include?(x) } &&
         !rerun.include?('DELETE')
    die('a re-run does not tell a release that differs from one it could not read, or deletes a published release')
  end
  # A tag answer that is not a ref with an object was not read (status 2).
  die('tag_on_commit does not check that a 200 answer is a ref with an object') unless
    r.include?(%q[if [ "$code" = 200 ] && ! jq -e '(.ref | type) == "string" and (.object | type) == "object"' "$w/tag.json"])
  g = step('gate', 'No tag v<version>, or only one on the candidate commit')['run']
  die('gate does not read the tag with ci_gate.sh tag') unless g.include?(%("#{TRUSTED}/ci_gate.sh" tag))
  ok('gate checks the tag; github-release makes or reuses it, then drafts, checks and publishes, and deletes a published release that fails the check or that someone else published')

when 'ci-query'
  r = step('gate', 'ci passed on this commit for a push to main, in the run the signed list names')['run']
  die('the ci runs query is not limited to push runs on main') unless r.include?('runs?head_sha=$COMMIT&event=push&branch=main&per_page=100')
  ok('the ci runs query asks for push runs on main only')

when 'resume'
  ps = job('publish')['steps']
  auth = ps.find { |s| s['uses'].to_s.start_with?('rust-lang/crates-io-auth-action@') }
  pub = ps.find { |s| s['name'] == 'Publish' }
  die('the token exchange or cargo publish runs for a version crates.io has') unless auth && pub && auth['if'] == SKIP && pub['if'] == SKIP
  cmp = step('publish', 'The crate on crates.io matches the signed list')
  die('the crates.io comparison is conditional') if cmp['if']
  up = job('verify-signed')['steps'].find { |s| s['uses'].to_s.start_with?('actions/upload-artifact@') }
  die('the artifact upload cannot run twice') unless up && up['with']['overwrite'] == true
  ok('a run can be repeated: publish skips a version crates.io has and still checks it')

when 'no-soft-fail'
  # A failing step stops its job, and a stopped job stops the release: no
  # job or step carries on after a failure, every step runs in bash with
  # GitHub's -e, and only the two publish steps that skip a version
  # crates.io already has may be skipped.
  die("release.yml: defaults #{R['defaults'].inspect}") if R.key?('defaults')
  JOBS.each do |n, j|
    die("#{n}: job continue-on-error #{j['continue-on-error'].inspect}") if j.key?('continue-on-error')
    die("#{n}: defaults #{j['defaults'].inspect}") if j.key?('defaults')
    j['steps'].each do |s|
      label = "#{n}/#{s['name'] || s['uses']}"
      die("#{label}: continue-on-error #{s['continue-on-error'].inspect}") if s.key?('continue-on-error')
      die("#{label}: shell #{s['shell'].inspect}") unless s['shell'].nil? || s['shell'] == 'bash'
      next unless s.key?('if')
      allowed = n == 'publish' && s['if'] == SKIP &&
                (s['name'] == 'Publish' || s['uses'].to_s.start_with?('rust-lang/crates-io-auth-action@'))
      die("#{label}: if #{s['if'].inspect}") unless allowed
    end
  end
  ok('no job or step continues after a failure or is skipped, except the two publish steps')

when 'pinned-only'
  # Every script a step names, from the trusted checkout or by its file
  # name, is one of the five whose hashes RELEASE_SCRIPTS_SHA256 pins.
  JOBS.each do |n, j|
    j['steps'].each do |s|
      r = s['run'].to_s
      names = r.scan(%r{(?:\$\{?S\}?/|trusted/scripts/)([A-Za-z0-9_.-]+)}).flatten +
              r.scan(/([A-Za-z0-9_.-]+\.(?:sh|bash|rb|py|pl))\b/).flatten
      names.uniq.each do |name|
        die("#{n}/#{s['name']}: runs #{name}, which RELEASE_SCRIPTS_SHA256 does not pin") unless SCRIPTS.include?(name)
      end
    end
  end
  ok('every trusted script a step runs is pinned')

when 'step-run'
  # ruby check_release_workflow.rb <repo> step-run <job> <step name>
  print step(ARGV[2].to_s, ARGV[3].to_s)['run']
  exit 0

when 'rc-step-run'
  # ruby check_release_workflow.rb <repo> rc-step-run <job> <step name>,
  # from release-candidate.yml.
  j = RC_JOBS[ARGV[2].to_s] || die("release-candidate.yml has no job #{ARGV[2]}")
  s = (j['steps'] || []).find { |x| x['name'] == ARGV[3].to_s } || die("#{ARGV[2]}: no step \"#{ARGV[3]}\"")
  print s['run']
  exit 0

when 'candidate-status'
  # release-candidate.yml: started only by ci on a push to main in this
  # repository; candidate builds with read access only; list-status runs
  # only after candidate, may write commit statuses and nothing else, and
  # runs no program: one step, no checkout, no action.
  on = triggers(RC)
  want_on = { 'workflow_run' => { 'workflows' => ['ci'], 'types' => ['completed'], 'branches' => ['main'] } }
  die("release-candidate on: #{on.inspect}") unless on == want_on
  die("release-candidate top-level permissions: #{RC['permissions'].inspect}") unless RC['permissions'] == {}
  die("release-candidate jobs: #{RC_JOBS.keys.inspect}") unless RC_JOBS.keys == %w[candidate list-status]
  c = RC_JOBS['candidate']
  die("candidate: permissions #{c['permissions'].inspect}") unless c['permissions'] == { 'contents' => 'read' }
  die("candidate: if #{c['if'].inspect}") unless c['if'].to_s.strip == CANDIDATE_IF
  outs = c['outputs'] || {}
  die("candidate outputs: #{outs.inspect}") unless outs['list_sha256'] == '${{ steps.candidate.outputs.list_sha256 }}' &&
                                                   outs['version'] == '${{ steps.candidate.outputs.version }}'
  l = RC_JOBS['list-status']
  die("list-status: permissions #{l['permissions'].inspect}") unless l['permissions'] == { 'statuses' => 'write' }
  die("list-status: needs #{l['needs'].inspect}") unless [l['needs']].flatten == ['candidate']
  %w[if environment continue-on-error defaults uses].each { |k| die("list-status: #{k} #{l[k].inspect}") if l.key?(k) }
  steps = l['steps'] || []
  die("list-status: steps #{steps.map { |s| s['name'] || s['uses'] }.inspect}") unless steps.size == 1 && steps[0]['name'] == STATUS_STEP
  s = steps[0]
  die('list-status: the step uses an action') if s.key?('uses')
  die("list-status: shell #{s['shell'].inspect}") unless s['shell'] == 'bash'
  %w[if continue-on-error working-directory].each { |k| die("list-status: step #{k}") if s.key?(k) }
  want_env = {
    'GH_TOKEN' => '${{ github.token }}', 'REPO' => '${{ github.repository }}',
    'HEAD_SHA' => '${{ github.event.workflow_run.head_sha }}', 'CI_RUN' => '${{ github.event.workflow_run.id }}',
    'RUN_URL' => '${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}',
    'VERSION' => '${{ needs.candidate.outputs.version }}', 'LIST_SHA256' => '${{ needs.candidate.outputs.list_sha256 }}'
  }
  die("list-status: env #{s['env'].inspect}") unless s['env'] == want_env
  r = s['run'].to_s
  die('list-status: reads ${{ }} inside run') if r.include?('${{')
  ['"https://api.github.com/repos/$REPO/statuses/$HEAD_SHA"', '\"context\":\"cretula/release-list\"', STATUS_DESC].each do |x|
    die("list-status: the step lacks #{x}") unless r.include?(x)
  end
  signer = File.read(File.join($root, 'ops', 'signer', 'sign_release.ps1'))
  die('sign_release.ps1 does not read the context cretula/release-list') unless signer.include?("$StatusContext = 'cretula/release-list'")
  die('sign_release.ps1 does not build the same description') unless
    signer.include?('"release-v$($info.Version).txt sha256=$($info.ListHash) ci-run=$($info.CiRun)"')
  ok('release-candidate: list-status writes only commit statuses, after candidate, for ci on a push to main')

when 'status-writers'
  writers = []
  workflows.each do |b, w|
    die("#{b}: no top-level permissions") unless w.key?('permissions')
    scan = lambda do |where, p|
      writers << where if p == 'write-all' || (p.is_a?(Hash) && p['statuses'] == 'write')
    end
    scan.call(b, w['permissions'])
    (w['jobs'] || {}).each { |n, j| scan.call("#{b}/#{n}", j['permissions']) }
  end
  die("statuses: write in #{writers.inspect}") unless writers == ['release-candidate.yml/list-status']
  ok('only release-candidate.yml/list-status can write commit statuses')

when 'signer-pins'
  lines = (RC['env'] || {})['SIGNER_SCRIPTS_SHA256'].to_s.lines.map(&:chomp).reject(&:empty?)
  names = []
  lines.each do |l|
    m = %r{\A([0-9a-f]{64})  ops/signer/([A-Za-z0-9._-]+)\z}.match(l) or die("not a pin line: #{l}")
    names << m[2]
    actual = Digest::SHA256.file(File.join($root, 'ops', 'signer', m[2])).hexdigest
    unless actual == m[1]
      die("ops/signer/#{m[2]} is #{actual}, release-candidate.yml pins #{m[1]}: update SIGNER_SCRIPTS_SHA256")
    end
  end
  die("pinned signer scripts: #{names.inspect}") unless names == SIGNER
  ok('the signer pins in release-candidate.yml match ops/signer/')

when 'install-command'
  # The one-time setup command sits in a comment of release-candidate.yml
  # (a change to it needs the maintainer's Code Owner approval), RELEASING.md quotes it
  # word for word, and it runs install_signer.ps1 only after comparing its
  # SHA-256 with the pin for ops/signer/install_signer.ps1.
  rc_text = File.read(File.join($wfdir, 'release-candidate.yml'))
  lines = rc_text.lines.map(&:chomp).select { |l| l.start_with?(INSTALL_PREFIX) }
  die("release-candidate.yml: #{lines.size} install command lines") unless lines.size == 1
  cmd = lines[0].sub(/\A  #   /, '')
  die("the install command is not the reviewed one:\n#{cmd}") unless cmd == INSTALL_CMD
  die('RELEASING.md does not quote the install command as it is') unless File.read(File.join($root, 'RELEASING.md')).include?(cmd)
  ok('the install command checks install_signer.ps1 against its pin, and RELEASING.md quotes it')

when 'signer-lockdown'
  # run.ps1 and sign_release.ps1 switch module autoloading off and set
  # PSModulePath to $PSHOME\Modules before anything but Set-StrictMode
  # runs, import the two modules they use by full path, and check every
  # cmdlet with Get-Command (ops/signer/test_signer.ps1 checks the same on
  # Windows from the syntax tree, and that a module in PSModulePath is not
  # loaded).
  # Before the lock-down only these lines: blank, comment, the attribute,
  # parameters declared without a default value (a default can be any
  # expression, run before the body), and the two settings.
  param = '\[(switch|string)\]\$[A-Za-z]+'
  allowed = /\A(|#.*|\[CmdletBinding\(\)\]|param\((\s*#{param}\s*,)*(\s*#{param})?\s*\)?|\s+#{param},?|\)|Set-StrictMode -Version 2\.0|\$ErrorActionPreference = 'Stop')\z/
  %w[run.ps1 sign_release.ps1].each do |f|
    lines = File.read(File.join($root, 'ops', 'signer', f)).lines.map(&:chomp)
    die("#{f}: the first line is not the start of the comment-based help (<#)") unless lines[0] == '<#'
    help_end = lines.index('#>') or die("#{f}: no comment-based help")
    die("#{f}: the comment-based help ends inside a line") if lines[1...help_end].any? { |l| l.include?('#>') }
    at = lines.index("$PSModuleAutoLoadingPreference = 'None'") or die("#{f}: module autoloading is not switched off")
    die("#{f}: module autoloading is switched off inside the help") if at < help_end
    bad = lines[(help_end + 1)...at].reject { |l| l =~ allowed }
    die("#{f}: runs this before switching module autoloading off: #{bad.first}") unless bad.empty?
    die("#{f}: PSModulePath is not set to $PSHOME\\Modules next") unless lines[at + 1] == "$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')"
    text = code_lines(lines[help_end + 1..-1].join("\n") + "\n")
    [%q[Microsoft.PowerShell.Core\Import-Module -Name ([IO.Path]::Combine($PSHOME, 'Modules', $lockModule, $lockModule + '.psd1'))],
     %q[Microsoft.PowerShell.Core\Get-Command -Name $lockName -All -ErrorAction SilentlyContinue],
     %q[$lockCmd[0].CommandType -ne [Management.Automation.CommandTypes]::Cmdlet],
     '$UsedCmdlets = @{'].each do |x|
      die("#{f}: the lock-down lacks #{x}") unless text.include?(x)
    end
    %w[Core Utility Management].each do |mod|
      die("#{f}: $UsedCmdlets lists no cmdlet of Microsoft.PowerShell.#{mod}") unless
        text =~ /^\s+'Microsoft\.PowerShell\.#{mod}' = @\('[A-Z][a-zA-Z]*-[A-Z][a-zA-Z]*'/
    end
  end
  ok('run.ps1 and sign_release.ps1 load modules only from $PSHOME\\Modules and check their cmdlets first')

when 'signer-not-run'
  # No workflow step names a file under ops/signer/: the signer scripts
  # run only on the maintainer's Windows machine.
  workflows.each do |b, w|
    (w['jobs'] || {}).each do |n, j|
      (j['steps'] || []).each do |s|
        text = [s['run'], s['uses'], s['with'], s['working-directory']].to_s
        die("#{b}/#{n}/#{s['name'] || s['uses']}: names ops/signer") if text.include?('ops/signer')
      end
      die("#{b}/#{n}: names ops/signer") if [j['uses'], j['with']].to_s.include?('ops/signer')
    end
  end
  ok('no workflow step names ops/signer')

else
  die("unknown check: #{$check}")
end
