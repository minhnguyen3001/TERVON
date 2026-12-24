# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def restore(params)
    Marshal.load(Base64.decode64(params[:state]))
  end
end
