# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def encrypt(params)
    c = OpenSSL::Cipher.new('des-ede3-cbc')
    c.encrypt
    c.update(params[:data]) + c.final
  end
end
