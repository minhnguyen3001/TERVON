# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def ping(params)
    `ping -c 1 #{params[:host]}`
  end
end
