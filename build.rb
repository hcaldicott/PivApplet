#!/usr/bin/env ruby

require 'fileutils'

VER = "0.9.1"

FLAGS = {
	'R' => 'PIV_SUPPORT_RSA',
	'E' => 'PIV_SUPPORT_EC',
	'e' => 'PIV_SUPPORT_ECCP384',
	'S' => 'PIV_STRICT_CONTACTLESS',
	'A' => 'YKPIV_ATTESTATION',
	'x' => 'APPLET_EXTLEN',
	'L' => 'APPLET_LOW_TRANSIENT',
	'a' => 'PIV_SUPPORT_AES',
	'D' => 'PIV_SUPPORT_3DES',
	'C' => 'PIV_CERT_METADATA_FALLBACK'
}

def build(ver, jcver, flags)
	sdk = File.join(ENV.fetch('JC_SDKS'), "#{jcver}_kit")
	properties = FLAGS.map do |letter, name|
		"-D#{name}=#{flags.include?(letter)}"
	end
	env = { 'JC_HOME' => sdk, 'JC_CLASSIC_HOME' => sdk }
	abort "Build failed for #{jcver} #{flags}" unless
	    system(env, 'ant', *properties, 'clean', 'dist')
	FileUtils.mv('bin/PivApplet.cap', "dist/PivApplet-#{ver}-#{jcver}-#{flags}.cap")
end

# The Java Card version and flags of every build which we release
PROFILES = [
	'jc221-RSaD',
	'jc221-RSAaD',
	'jc221-RSLaD',
	'jc221-RSLD',

	'jc222-RSAaD',
	'jc222-RSAxaD',
	'jc222-RAxaD',
	'jc222-RSxLD',

	'jc304-ESxLaD',
	'jc304-EexLaD',
	'jc304-EexLaDC',
	'jc304-EeAxLaDC',
	'jc304-REexLaD',
	'jc304-REexLaDC',
	'jc304-REeAxLaDC',
	'jc304-RSxLaD',
	'jc304-REeSAa',
	'jc304-REeSAaD',
	'jc304-REeSAxa',
	'jc304-REeSAxaD',
	'jc304-REeAxaD'
]

# Usage: build.rb [PROFILE...], or build.rb --list
if ARGV == ['--list']
	puts PROFILES
	exit
end
unknown = ARGV - PROFILES
abort "No such profile: #{unknown.join(', ')}" unless unknown.empty?

FileUtils.mkdir_p('dist')
(ARGV.empty? ? PROFILES : ARGV).each do |profile|
	build(VER, *profile.split('-'))
end
