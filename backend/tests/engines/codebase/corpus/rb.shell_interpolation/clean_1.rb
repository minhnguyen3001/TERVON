# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def list(params)
    system('ls', '-l', params[:dir])
  end
end
