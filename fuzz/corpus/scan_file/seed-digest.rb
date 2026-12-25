require 'openssl'
d = OpenSSL::Digest.new('MD5')
k = OpenSSL::PKey::RSA.new(1024)
