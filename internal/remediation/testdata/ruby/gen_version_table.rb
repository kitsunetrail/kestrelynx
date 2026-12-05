all = %w[0 1 1.0 1.0.0 1.2 1.2.0 1.2.3 1.2.3.0 1.2.3.4 1.2.3.4.5 1.2.10 1.2.9 1.10 1.9 1.0.a 1.0.0.a 1.a 1.0.0.b 1.0.0.rc1 1.0.0.rc.1 1.0.0.rc10 1.0.0.rc2 1.0.0.RC1 1.0.0.a.0 1.0.a.1 1.0.a1 1.0.a.0.0 1.2.3.pre 1.3.0.pre 1.3.a 1.3 2.0 2.0.0.beta1 0.0.1 0.0.0 0.1 0.9.9 0.10.0 4.0.0.a 4 3.4.5 3.4.5.2 3.5.0 8.0.5 8.0.5.2 8.1.4.1 8.0.4 99999999999999999999.1 99999999999999999998.1 1.a.2 1.0.0.a.1.0 7.1.0.rc1 10.0 9.99.99 1.2.3.alpha.0.0 20240101 1.0b1 1.0.0b1 1.a.0.b 1.a.b 0.a 0.0.a 1.a.0 1.0.0.a.0.b 1.0a 1.0.a.0.0.0 1.a0b 1.a0 1.a00b 1.a.0b]
subset = %w[0 0.a 1.a0b 1.a.0.b 1.a.b 1.a00b 1.a.0 1.0.0.a.0.b 1.0 1.2 1.2.0 1.2.3 1.2.3.4 1.2.9 1.2.10 1.3.0.pre 1.3 1.0.0.a 1.0.0.rc1 1.a 2.0 3.4.5 3.5.0 3.9 8.0.5 8.0.5.2 8.1.4.1 4.1.dev 4.0.9 99999999999999999999.1 1.2.3.pre]
reqs = ["= 1.2", "= 1.2.0", "= 1.0.0.a", "= 1.a.b", "= 1.a0b", "= 1.a.0.b", ">= 0.a", "!= 1.2", "> 1.2", "< 1.2", ">= 1.2", "<= 1.2", "~> 1", "~> 1.2", "~> 1.2.0", "~> 1.2.3", "~> 1.2.3.4", "~> 0", "~> 0.1", "~> 0.0.1", "~> 1.0.0.a", "~> 1.0.a", "~> 1.a", "~> 3.4.5", "~> 8.0.5", "~> 8.0.5.2", ">= 0", ">= 0.0", "< 4.1.dev", "< 2.a", "<= 1.0.0.a", "> 1.0.0.a", "1.2", "= 99999999999999999999.1", "~> 99999999999999999999", ">= 3.2"]
puts "// Code generated from RubyGems #{Gem::VERSION} (Ruby #{RUBY_VERSION}); DO NOT EDIT."
puts "package remediation"
puts
puts "// rubyGemsVersion is the RubyGems the expected values below come from."
puts "const rubyGemsVersion = #{Gem::VERSION.inspect}"
puts
puts "var gemCompareTable = []struct {"
puts "\ta, b string"
puts "\twant int"
puts "}{"
subset.each do |a|
  subset.each do |b|
    puts "\t{#{a.inspect}, #{b.inspect}, #{Gem::Version.new(a) <=> Gem::Version.new(b)}},"
  end
end
puts "}"
puts
puts "var gemReleaseBumpTable = []struct {"
puts "\tv, release, bump string"
puts "\tpre bool"
puts "}{"
all.each do |a|
  v = Gem::Version.new(a)
  puts "\t{#{a.inspect}, #{v.release.to_s.inspect}, #{v.bump.to_s.inspect}, #{v.prerelease?}},"
end
puts "}"
puts
puts "var gemReqTable = []struct {"
puts "\treq, version string"
puts "\twant bool"
puts "}{"
reqs.each do |r|
  req = Gem::Requirement.new(r)
  subset.each do |v|
    puts "\t{#{r.inspect}, #{v.inspect}, #{req.satisfied_by?(Gem::Version.new(v))}},"
  end
end
puts "}"
puts
puts "var gemReqSetTable = []struct {"
puts "\treqs []string"
puts "\tversion string"
puts "\twant bool"
puts "}{"
sets = [[">= 1.2", "< 2"], ["~> 8.0.5", ">= 8.0.5.2"], ["~> 1.2", "!= 1.5"], [">= 1.0", "~> 1.2.3", "< 1.2.9"], ["~> 3.4.5", ">= 3.5.2"], [">= 4.1", "< 4.1.dev"], []]
sets.each do |s|
  req = Gem::Requirement.new(*s)
  subset.each do |v|
    puts "\t{[]string{#{s.map(&:inspect).join(', ')}}, #{v.inspect}, #{req.satisfied_by?(Gem::Version.new(v))}},"
  end
end
puts "}"
