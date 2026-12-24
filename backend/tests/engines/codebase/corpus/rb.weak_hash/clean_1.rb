# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def fingerprint(params)
    BCrypt::Password.create(params[:password])
  end
end
