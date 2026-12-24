# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def encrypt(params)
    c = OpenSSL::Cipher::AES.new(256, :ECB)
    c.encrypt
    c.update(params[:data]) + c.final
  end
end
